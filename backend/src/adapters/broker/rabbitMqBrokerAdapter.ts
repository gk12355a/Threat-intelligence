import crypto from 'node:crypto';
import amqplib, { ConsumeMessage, Options } from 'amqplib';
import { logger } from '../../security/logger';
import {
  BrokerMessage,
  DlqMessage,
  MessageBroker,
  MessageHandler,
  QueueStatusSnapshot,
} from '../broker';
import { HealthPingResult } from '../db/types';

export interface AmqpChannelLike {
  assertExchange(exchange: string, type: string, options?: Options.AssertExchange): Promise<unknown>;
  assertQueue(queue: string, options?: Options.AssertQueue): Promise<{ queue: string; messageCount: number; consumerCount: number }>;
  bindQueue(queue: string, source: string, pattern: string): Promise<unknown>;
  checkQueue(queue: string): Promise<{ queue: string; messageCount: number; consumerCount: number }>;
  prefetch?(count: number): Promise<unknown>;
  publish(exchange: string, routingKey: string, content: Buffer, options?: Options.Publish): boolean;
  consume(
    queue: string,
    onMessage: (msg: ConsumeMessage | null) => void,
    options?: Options.Consume
  ): Promise<{ consumerTag: string }>;
  ack(message: ConsumeMessage): void;
  nack(message: ConsumeMessage, allUpTo?: boolean, requeue?: boolean): void;
  close(): Promise<void>;
}

export interface AmqpConnectionLike {
  createChannel(): Promise<AmqpChannelLike>;
  close(): Promise<void>;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export interface RabbitMqBrokerOptions {
  rabbitmqUrl?: string;
  exchange?: string;
  dlx?: string;
  dlq?: string;
  retryTtlMs?: number;
  queues?: string[];
  connection?: AmqpConnectionLike;
  channel?: AmqpChannelLike;
  connectFn?: (url: string) => Promise<AmqpConnectionLike>;
}

interface QueueMetrics {
  pending: number;
  processed: number;
  retried: number;
  deduplicated: number;
}

const DEFAULT_QUEUES = ['bulk-lookup', 'feed-ingestion'];

export class RabbitMqBrokerAdapter implements MessageBroker {
  public readonly driver = 'rabbitmq (amqplib)';
  private connection: AmqpConnectionLike | null = null;
  private channel: AmqpChannelLike | null = null;
  private currentStatus = 'DISCONNECTED';

  private readonly rabbitmqUrl: string;
  private readonly exchange: string;
  private readonly dlx: string;
  private readonly dlq: string;
  private readonly retryTtlMs: number;
  private readonly knownQueues = new Set<string>();
  private readonly handlers = new Map<string, MessageHandler<any>>();
  private readonly idempotencySeen = new Set<string>();
  private readonly metrics = new Map<string, QueueMetrics>();
  private readonly dlqCache: DlqMessage[] = [];
  private readonly activeTasks = new Set<Promise<void>>();
  private readonly injectedConnection?: AmqpConnectionLike;
  private readonly injectedChannel?: AmqpChannelLike;
  private readonly connectFn: (url: string) => Promise<AmqpConnectionLike>;
  private lastKnownDlqQueueCount = 0;

  constructor(options: RabbitMqBrokerOptions) {
    this.rabbitmqUrl = options.rabbitmqUrl ?? '';
    this.exchange = options.exchange ?? 'sentinel.direct';
    this.dlx = options.dlx ?? 'sentinel.dlx';
    this.dlq = options.dlq ?? 'sentinel.dlq';
    this.retryTtlMs = options.retryTtlMs ?? 5000;
    this.injectedConnection = options.connection;
    this.injectedChannel = options.channel;
    this.connectFn =
      options.connectFn ??
      (async (url: string) => (await amqplib.connect(url)) as unknown as AmqpConnectionLike);

    if (!this.injectedChannel && !this.injectedConnection && !this.rabbitmqUrl) {
      throw new Error('BROKER_DRIVER=rabbitmq yêu cầu RABBITMQ_URL hoặc injected connection/channel.');
    }

    for (const q of options.queues ?? DEFAULT_QUEUES) {
      this.knownQueues.add(q);
      this.getOrCreateMetrics(q);
    }
  }

  get status(): string {
    return this.currentStatus;
  }

  private getOrCreateMetrics(queue: string): QueueMetrics {
    let m = this.metrics.get(queue);
    if (!m) {
      m = { pending: 0, processed: 0, retried: 0, deduplicated: 0 };
      this.metrics.set(queue, m);
    }
    return m;
  }

  private async assertQueueTopology(channel: AmqpChannelLike, queue: string): Promise<void> {
    await channel.assertQueue(queue, {
      durable: true,
      arguments: {
        'x-dead-letter-exchange': this.dlx,
        'x-dead-letter-routing-key': queue,
      },
    });
    await channel.bindQueue(queue, this.exchange, queue);
    await channel.bindQueue(this.dlq, this.dlx, queue);

    const retryQueue = `${queue}.retry`;
    await channel.assertQueue(retryQueue, {
      durable: true,
      arguments: {
        'x-message-ttl': this.retryTtlMs,
        'x-dead-letter-exchange': this.exchange,
        'x-dead-letter-routing-key': queue,
      },
    });
    await channel.bindQueue(retryQueue, this.exchange, retryQueue);
  }

  private async startConsumer(channel: AmqpChannelLike, queue: string): Promise<void> {
    await channel.consume(
      queue,
      (rawMsg) => {
        if (!rawMsg) return;
        const task = this.handleDelivery(channel, queue, rawMsg).finally(() => {
          this.activeTasks.delete(task);
        });
        this.activeTasks.add(task);
      },
      { noAck: false }
    );
  }

  async connect(): Promise<void> {
    if (this.channel && this.currentStatus === 'UP') return;

    if (this.injectedChannel) {
      this.connection = this.injectedConnection ?? null;
      this.channel = this.injectedChannel;
    } else if (this.injectedConnection) {
      this.connection = this.injectedConnection;
      this.channel = await this.connection.createChannel();
    } else {
      const conn = await this.connectFn(this.rabbitmqUrl);
      conn.on?.('close', () => {
        this.currentStatus = 'DOWN';
      });
      conn.on?.('error', (err) => {
        this.currentStatus = 'DEGRADED';
        logger.warn('RabbitMQ connection error', {
          error: err instanceof Error ? err.message : String(err),
        });
      });
      this.connection = conn;
      this.channel = await conn.createChannel();
    }

    const ch = this.channel;
    await ch.prefetch?.(10);
    await ch.assertExchange(this.exchange, 'direct', { durable: true });
    await ch.assertExchange(this.dlx, 'direct', { durable: true });
    await ch.assertQueue(this.dlq, { durable: true });
    await ch.bindQueue(this.dlq, this.dlx, this.dlq);

    for (const queue of this.knownQueues) {
      await this.assertQueueTopology(ch, queue);
      if (this.handlers.has(queue)) {
        await this.startConsumer(ch, queue);
      }
    }

    this.currentStatus = 'UP';
  }

  registerHandler<T>(queue: string, handler: MessageHandler<T>): void {
    this.handlers.set(queue, handler as MessageHandler<any>);
    this.knownQueues.add(queue);
    this.getOrCreateMetrics(queue);
    if (this.channel && this.currentStatus === 'UP') {
      void this.assertQueueTopology(this.channel, queue).then(() =>
        this.startConsumer(this.channel!, queue)
      );
    }
  }

  enqueue<T>(
    queue: string,
    payload: T,
    options: { idempotencyKey?: string; maxAttempts?: number } = {}
  ): { queued: boolean; deduplicated: boolean; messageId: string } {
    this.knownQueues.add(queue);
    const m = this.getOrCreateMetrics(queue);
    const messageId = crypto.randomUUID();

    if (options.idempotencyKey) {
      const idemKey = `${queue}:${options.idempotencyKey}`;
      if (this.idempotencySeen.has(idemKey)) {
        m.deduplicated += 1;
        return { queued: false, deduplicated: true, messageId };
      }
      this.idempotencySeen.add(idemKey);
      if (this.idempotencySeen.size > 50_000) {
        const first = this.idempotencySeen.values().next().value;
        if (first) this.idempotencySeen.delete(first);
      }
    }

    if (!this.channel) {
      throw new Error('RabbitMqBrokerAdapter chưa kết nối. Vui lòng gọi await broker.connect() trước khi enqueue.');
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
    const body = Buffer.from(JSON.stringify(msg), 'utf8');
    this.channel.publish(this.exchange, queue, body, {
      persistent: true,
      contentType: 'application/json',
      messageId,
      headers: {
        'x-retry-count': 0,
        'x-max-attempts': msg.maxAttempts,
        'x-idempotency-key': options.idempotencyKey ?? '',
      },
    });

    return { queued: true, deduplicated: false, messageId };
  }

  private async handleDelivery(
    channel: AmqpChannelLike,
    queue: string,
    rawMsg: ConsumeMessage
  ): Promise<void> {
    const m = this.getOrCreateMetrics(queue);
    const headers = rawMsg.properties?.headers ?? {};
    const retryCount = Number(headers['x-retry-count'] ?? 0);
    const maxAttempts = Number(headers['x-max-attempts'] ?? 3);

    let decoded: BrokerMessage<any>;
    try {
      decoded = JSON.parse(rawMsg.content.toString('utf8')) as BrokerMessage<any>;
    } catch (parseErr) {
      const reason = `Malformed JSON payload: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`;
      const poison: BrokerMessage<any> = {
        id: String(rawMsg.properties?.messageId || crypto.randomUUID()),
        queue,
        payload: { raw: rawMsg.content.toString('utf8') },
        attempts: maxAttempts,
        maxAttempts,
        createdAt: new Date().toISOString(),
      };
      this.publishToDlq(channel, poison, reason);
      m.pending = Math.max(0, m.pending - 1);
      channel.ack(rawMsg);
      return;
    }

    const attempt = retryCount + 1;
    decoded.attempts = attempt;
    decoded.maxAttempts = maxAttempts;

    const handler = this.handlers.get(queue);
    if (!handler) {
      this.publishToDlq(channel, decoded, `No consumer registered for queue "${queue}"`);
      m.pending = Math.max(0, m.pending - 1);
      channel.ack(rawMsg);
      return;
    }

    try {
      await handler(decoded.payload, decoded);
      m.pending = Math.max(0, m.pending - 1);
      m.processed += 1;
      channel.ack(rawMsg);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      if (attempt < maxAttempts) {
        m.retried += 1;
        const retryBuf = Buffer.from(JSON.stringify(decoded), 'utf8');
        channel.publish(this.exchange, `${queue}.retry`, retryBuf, {
          persistent: true,
          contentType: 'application/json',
          messageId: decoded.id,
          headers: {
            ...headers,
            'x-retry-count': attempt,
            'x-max-attempts': maxAttempts,
            'x-error-reason': reason.slice(0, 500),
          },
        });
        channel.ack(rawMsg);
      } else {
        m.pending = Math.max(0, m.pending - 1);
        this.publishToDlq(channel, decoded, reason);
        channel.ack(rawMsg);
        logger.warn('RabbitMQ message moved to DLQ after exhausting retries', {
          messageId: decoded.id,
          queue,
          attempts: attempt,
          error: reason,
        });
      }
    }
  }

  private pushLocalDlq(msg: BrokerMessage<any>, error: string): DlqMessage {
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
    this.dlqCache.unshift(record);
    if (this.dlqCache.length > 200) {
      this.dlqCache.pop();
    }
    this.lastKnownDlqQueueCount = Math.max(this.lastKnownDlqQueueCount, this.dlqCache.length);
    return record;
  }

  private publishToDlq(channel: AmqpChannelLike, msg: BrokerMessage<any>, reason: string): DlqMessage {
    const record = this.pushLocalDlq(msg, reason);
    const body = Buffer.from(JSON.stringify(record), 'utf8');
    channel.publish(this.dlx, msg.queue, body, {
      persistent: true,
      contentType: 'application/json',
      messageId: msg.id,
      headers: {
        'x-original-queue': msg.queue,
        'x-retry-count': msg.attempts,
        'x-max-attempts': msg.maxAttempts,
        'x-error-reason': reason.slice(0, 500),
        'x-failed-at': record.failedAt,
      },
    });
    return record;
  }

  requeue(messageId?: string): number {
    let targets: DlqMessage[] = [];
    if (messageId) {
      const idx = this.dlqCache.findIndex((d) => d.id === messageId);
      if (idx !== -1) {
        targets = this.dlqCache.splice(idx, 1);
      }
    } else {
      targets = this.dlqCache.splice(0, this.dlqCache.length);
    }

    for (const item of targets) {
      if (item.idempotencyKey) {
        this.idempotencySeen.delete(`${item.queue}:${item.idempotencyKey}`);
      }
      const payload =
        item.payload && typeof item.payload === 'object'
          ? { ...(item.payload as Record<string, unknown>), requeued: true }
          : item.payload;
      this.enqueue(item.queue, payload, { maxAttempts: item.maxAttempts });
    }
    this.lastKnownDlqQueueCount = this.dlqCache.length;
    return targets.length;
  }

  simulatePoisonMessage(queue = 'feed-ingestion'): DlqMessage {
    this.knownQueues.add(queue);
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
    const reason =
      'Simulated poison message: SyntaxError unexpected token in upstream threat feed payload';
    if (this.channel) {
      return this.publishToDlq(this.channel, msg, reason);
    }
    return this.pushLocalDlq(msg, reason);
  }

  getStatus(): QueueStatusSnapshot {
    const queues: Record<string, QueueMetrics> = {};
    for (const [k, v] of this.metrics.entries()) {
      queues[k] = { ...v };
    }
    return {
      driver: this.driver,
      queues,
      dlqCount: Math.max(this.dlqCache.length, this.lastKnownDlqQueueCount),
      dlqMessages: this.dlqCache.slice(0, 50),
    };
  }

  async ping(): Promise<HealthPingResult> {
    const start = Date.now();
    if (!this.channel) {
      return {
        ok: false,
        latencyMs: 0,
        detail: `${this.driver} (not connected)`,
      };
    }
    try {
      await this.channel.assertExchange(this.exchange, 'direct', { durable: true });
      const info = await this.channel.checkQueue(this.dlq);
      this.lastKnownDlqQueueCount = Number(info?.messageCount ?? this.dlqCache.length);
      this.currentStatus = 'UP';
      return {
        ok: true,
        latencyMs: Math.max(0, Date.now() - start),
        detail: `${this.driver} (dlq=${this.dlq}, messages=${info?.messageCount ?? 0})`,
      };
    } catch (err) {
      this.currentStatus = 'DOWN';
      return {
        ok: false,
        latencyMs: Math.max(0, Date.now() - start),
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async drain(timeoutMs = 5000): Promise<void> {
    const start = Date.now();
    while (this.activeTasks.size > 0 && Date.now() - start < timeoutMs) {
      await Promise.allSettled(Array.from(this.activeTasks));
    }
  }

  async close(): Promise<void> {
    try {
      await this.channel?.close();
    } catch {
      // ignore close errors
    }
    try {
      await this.connection?.close();
    } catch {
      // ignore close errors
    }
    this.channel = null;
    this.connection = null;
    this.currentStatus = 'CLOSED';
  }
}
