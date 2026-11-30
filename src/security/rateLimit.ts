interface Bucket {
  timestamps: number[];
  blockedUntil: number;
}

export class RateLimiter {
  private buckets = new Map<string, Bucket>();
  private lastCleanup = Date.now();

  check(
    key: string,
    maxRequests: number,
    windowMs: number,
    blockDurationMs = 0
  ): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const now = Date.now();
    if (now - this.lastCleanup > 60_000) {
      this.cleanup(now);
    }

    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { timestamps: [], blockedUntil: 0 };
      this.buckets.set(key, bucket);
    }

    if (bucket.blockedUntil > now) {
      return {
        allowed: false,
        retryAfterSec: Math.ceil((bucket.blockedUntil - now) / 1000),
        remaining: 0,
      };
    }

    const cutoff = now - windowMs;
    while (bucket.timestamps.length > 0 && bucket.timestamps[0] <= cutoff) {
      bucket.timestamps.shift();
    }

    if (bucket.timestamps.length >= maxRequests) {
      if (blockDurationMs > 0) {
        bucket.blockedUntil = now + blockDurationMs;
      }
      const oldest = bucket.timestamps[0] ?? now;
      const retryAfterMs = Math.max(1000, blockDurationMs || oldest + windowMs - now);
      return {
        allowed: false,
        retryAfterSec: Math.ceil(retryAfterMs / 1000),
        remaining: 0,
      };
    }

    bucket.timestamps.push(now);
    return {
      allowed: true,
      retryAfterSec: 0,
      remaining: Math.max(0, maxRequests - bucket.timestamps.length),
    };
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }

  private cleanup(now: number): void {
    this.lastCleanup = now;
    for (const [key, bucket] of this.buckets.entries()) {
      const latest = bucket.timestamps[bucket.timestamps.length - 1] ?? 0;
      if (bucket.blockedUntil < now && now - latest > 10 * 60_000) {
        this.buckets.delete(key);
      }
    }
  }
}

export const rateLimiter = new RateLimiter();

export function getClientIp(req: Request, server?: { requestIP?: (r: Request) => { address: string } | null }): string {
  try {
    const ip = server?.requestIP?.(req)?.address;
    if (ip) return ip;
  } catch {
    // ignore
  }
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0].trim().slice(0, 64) || "unknown";
  }
  return "unknown";
}
