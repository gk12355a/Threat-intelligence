export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  limit: number;
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  check(key: string, limit: number, windowSec: number): RateLimitResult {
    const now = Date.now();
    const windowMs = Math.max(1, windowSec) * 1000;
    const cutoff = now - windowMs;

    let timestamps = this.buckets.get(key);
    if (!timestamps) {
      timestamps = [];
      this.buckets.set(key, timestamps);
    }

    // Evict timestamps outside sliding window
    while (timestamps.length > 0 && timestamps[0] <= cutoff) {
      timestamps.shift();
    }

    if (timestamps.length >= limit) {
      const oldest = timestamps[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec,
        limit,
      };
    }

    timestamps.push(now);

    // Opportunistic cleanup when map gets large
    if (this.buckets.size > 10000) {
      for (const [k, list] of this.buckets.entries()) {
        if (list.length === 0 || list[list.length - 1] <= cutoff) {
          this.buckets.delete(k);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, limit - timestamps.length),
      retryAfterSec: 0,
      limit,
    };
  }

  reset(): void {
    this.buckets.clear();
  }
}
