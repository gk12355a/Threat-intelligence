import crypto from 'node:crypto';
import { logger } from '../security/logger';
import { RabbitMqBrokerAdapter } from './broker/rabbitMqBrokerAdapter';
import { HealthPingResult } from './db/types';

export interface BrokerMessage<T = unknown> {
  id: string;
  queue: string;
  payload: T;
  idempotencyKey?: string;
  attempts: number;
  maxAttempts: number;
  createdAt: string;
}

export interface DlqMessage {
  id: string;
  queue: string;
  payload: unknown;
  idempotencyKey?: string;
  attempts: number;
  maxAttempts: number;
  error: string;
  failedAt: string;
  createdAt: string;
}

export interface QueueStatusSnapshot {
  driver: string;
  queues: Record<string, { pending: number; processed: number; retried: number; deduplicated: number }>;
  dlqCount: number;
  dlqMessages: DlqMessage[];
}

export type MessageHandler<T = unknown> = (payload: T, message: BrokerMessage<T>) => Promise<void> | void;

export interface MessageBroker {
  readonly driver: string;
  readonly status: string;
  connect?(): Promise<void>;
  ping?(): Promise<HealthPingResult>;
  close?(): Promise<void>;
  registerHandler<T>(queue: string, handler: MessageHandler<T>): void;
  enqueue<T>(
    queue: string,
    payload: T,
    options?: { idempotencyKey?: string; maxAttempts?: number }
  ): { queued: boolean; deduplicated: boolean; messageId: string };
  requeue(messageId?: string): number;
  simulatePoisonMessage(queue?: string): DlqMessage;
  getStatus(): QueueStatusSnapshot;
  drain(timeoutMs?: number): Promise<void>;
}

interface QueueMetrics {
  pending: number;
  processed: number;
  retried: number;
  deduplicated: number;
}

export class InMemoryAsyncBroker implements MessageBroker {
  public readonly driver: string;
  public readonly status = 'UP';
  private readonly handlers = new Map<string, MessageHandler<any>>();
  private readonly idempotencySeen = new Set<string>();
  private readonly metrics = new Map<string, QueueMetrics>();
  private readonly dlq: DlqMessage[] = [];
  private readonly baseBackoffMs: number;
  private activeTasks = new Set<Promise<void>>();

  constructor(options: { driverLabel?: string; baseBackoffMs?: number } = {}) {
    this.driver = options.driverLabel ?? 'memory-async-dlq';
    this.baseBackoffMs = options.baseBackoffMs ?? 25;
  }

  private getOrCreateMetrics(queue: string): QueueMetrics {
    let m = this.metrics.get(queue);
    if (!m) {
      m = { pending: 0, processed: 0, retried: 0, deduplicated: 0 };
      this.metrics.set(queue, m);
    }
    return m;
  }

  registerHandler<T>(queue: string, handler: MessageHandler<T>): void {
    this.handlers.set(queue, handler as MessageHandler<any>);
    this.getOrCreateMetrics(queue);
  }

  enqueue<T>(
    queue: string,
    payload: T,
    options: { idempotencyKey?: string; maxAttempts?: number } = {}
  ): { queued: boolean; deduplicated: boolean; messageId: string } {
    const m = this.getOrCreateMetrics(queue);
    const messageId = crypto.randomUUID();

    if (options.idempotencyKey) {
      const idemKey = `${queue}:${options.idempotencyKey}`;
      if (this.idempotencySeen.has(idemKey)) {
        m.deduplicated += 1;
        return { queued: false, deduplicated: true, messageId };
      }
      this.idempotencySeen.add(idemKey);
      // Cap idempotency cache size to avoid unbounded memory growth
      if (this.idempotencySeen.size > 50000) {
        const first = this.idempotencySeen.values().next().value;
        if (first) this.idempotencySeen.delete(first);
      }
    }

    const msg: BrokerMessage<T> = {
      id: messageId,
      queue,
      payload,
      idempotencyKey: options.idempotencyKey,
      attempts: 0,
      maxAttempts: options.maxAttempts ?? 3,
      createdAt: new Date().toISOString(),
    };

    m.pending += 1;
    const task = this.processMessage(msg).finally(() => {
      this.activeTasks.delete(task);
    });
    this.activeTasks.add(task);

    return { queued: true, deduplicated: false, messageId };
  }

  private async processMessage<T>(msg: BrokerMessage<T>): Promise<void> {
    const m = this.getOrCreateMetrics(msg.queue);
    const handler = this.handlers.get(msg.queue);

    // Defer execution to next tick so HTTP responses can return 201/202 immediately
    await new Promise<void>((resolve) => setImmediate(resolve));

    if (!handler) {
      m.pending = Math.max(0, m.pending - 1);
      this.pushDlq(msg, `No consumer registered for queue "${msg.queue}"`);
      return;
    }

    let lastError = '';
    while (msg.attempts < msg.maxAttempts) {
      msg.attempts += 1;
      try {
        await handler(msg.payload, msg);
        m.pending = Math.max(0, m.pending - 1);
        m.processed += 1;
        return;
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        if (msg.attempts < msg.maxAttempts) {
          m.retried += 1;
          const delay = this.baseBackoffMs * Math.pow(2, msg.attempts - 1);
          await new Promise<void>((resolve) => setTimeout(resolve, delay));
        }
      }
    }

    m.pending = Math.max(0, m.pending - 1);
    this.pushDlq(msg, lastError || 'Unknown consumer failure');
    logger.warn('Message moved to DLQ after exhausting retries', {
      messageId: msg.id,
      queue: msg.queue,
      attempts: msg.attempts,
      error: lastError,
    });
  }

  private pushDlq(msg: BrokerMessage<any>, error: string): DlqMessage {
    const record: DlqMessage = {
      id: msg.id,
      queue: msg.queue,
      payload: msg.payload,
      idempotencyKey: msg.idempotencyKey,
      attempts: msg.attempts,
      maxAttempts: msg.maxAttempts,
      error,
      failedAt: new Date().toISOString(),
      createdAt: msg.createdAt,
    };
    this.dlq.unshift(record);
    if (this.dlq.length > 200) {
      this.dlq.pop();
    }
    return record;
  }

  requeue(messageId?: string): number {
    let targets: DlqMessage[] = [];
    if (messageId) {
      const idx = this.dlq.findIndex((d) => d.id === messageId);
      if (idx !== -1) {
        targets = this.dlq.splice(idx, 1);
      }
    } else {
      targets = this.dlq.splice(0, this.dlq.length);
    }

    for (const item of targets) {
      // Allow re-processing by clearing idempotency guard for requeued message
      if (item.idempotencyKey) {
        this.idempotencySeen.delete(`${item.queue}:${item.idempotencyKey}`);
      }
      // If it was a simulated poison message, mark sanitized so requeue succeeds cleanly in lab tests
      const payload =
        item.payload && typeof item.payload === 'object'
          ? { ...(item.payload as Record<string, unknown>), requeued: true }
          : item.payload;
      this.enqueue(item.queue, payload, {
        maxAttempts: item.maxAttempts,
      });
    }
    return targets.length;
  }

  simulatePoisonMessage(queue = 'feed-ingestion'): DlqMessage {
    this.getOrCreateMetrics(queue);
    const msg: BrokerMessage<Record<string, unknown>> = {
      id: crypto.randomUUID(),
      queue,
      payload: {
        simulatedPoison: true,
        feedId: 'mock-lab-feed',
        reason: 'Malformed upstream JSON payload (lab TC-FEED-02)',
      },
      attempts: 3,
      maxAttempts: 3,
      createdAt: new Date().toISOString(),
    };
    return this.pushDlq(
      msg,
      'Simulated poison message: SyntaxError unexpected token in upstream threat feed payload'
    );
  }

  getStatus(): QueueStatusSnapshot {
    const queues: Record<string, QueueMetrics> = {};
    for (const [k, v] of this.metrics.entries()) {
      queues[k] = { ...v };
    }
    return {
      driver: this.driver,
      queues,
      dlqCount: this.dlq.length,
      dlqMessages: this.dlq.slice(0, 50),
    };
  }

  async drain(timeoutMs = 5000): Promise<void> {
    const start = Date.now();
    while (this.activeTasks.size > 0 && Date.now() - start < timeoutMs) {
      await Promise.allSettled(Array.from(this.activeTasks));
    }
  }

  async connect(): Promise<void> {
    // No-op for in-memory broker
  }

  async ping(): Promise<HealthPingResult> {
    return { ok: true, latencyMs: 0, detail: this.driver };
  }

  async close(): Promise<void> {
    await this.drain(2000);
  }
}

export interface BrokerFactoryOptions {
  driver: 'memory' | 'rabbitmq' | 'kafka';
  rabbitmqUrl?: string;
  rabbitmqExchange?: string;
  rabbitmqDlx?: string;
  rabbitmqDlq?: string;
  rabbitmqRetryTtlMs?: number;
  kafkaBrokers?: string;
}

export type BrokerDriverCreator = (options: BrokerFactoryOptions) => MessageBroker;

export class BrokerDriverRegistry {
  private readonly creators = new Map<string, BrokerDriverCreator>();

  register(driver: string, creator: BrokerDriverCreator): this {
    this.creators.set(driver.trim().toLowerCase(), creator);
    return this;
  }

  create(options: BrokerFactoryOptions): MessageBroker {
    const key = options.driver.trim().toLowerCase();
    const creator = this.creators.get(key);
    if (!creator) {
      throw new Error(
        `Unsupported BROKER_DRIVER "${options.driver}". Supported: ${Array.from(this.creators.keys()).join(', ')}`
      );
    }
    return creator(options);
  }
}

export function createDefaultBrokerDriverRegistry(): BrokerDriverRegistry {
  return new BrokerDriverRegistry()
    .register('memory', () => new InMemoryAsyncBroker({ driverLabel: 'memory-async-dlq' }))
    .register('rabbitmq', (options) => {
      if (!options.rabbitmqUrl) {
        throw new Error('BROKER_DRIVER=rabbitmq yêu cầu RABBITMQ_URL.');
      }
      return new RabbitMqBrokerAdapter({
        rabbitmqUrl: options.rabbitmqUrl,
        exchange: options.rabbitmqExchange,
        dlx: options.rabbitmqDlx,
        dlq: options.rabbitmqDlq,
        retryTtlMs: options.rabbitmqRetryTtlMs,
      });
    })
    .register('kafka', (options) => {
      logger.warn(
        'Kafka adapter is documented as future extension; using InMemoryAsyncBroker fallback',
        { configuredDriver: 'kafka', kafkaBrokers: options.kafkaBrokers ? '[configured]' : '' }
      );
      return new InMemoryAsyncBroker({ driverLabel: 'memory-fallback (kafka-future)' });
    });
}

const defaultBrokerRegistry = createDefaultBrokerDriverRegistry();

export function createBrokerAdapter(
  options: BrokerFactoryOptions,
  registry: BrokerDriverRegistry = defaultBrokerRegistry
): MessageBroker {
  return registry.create(options);
}
