import hashlib

from fastapi import Request
from redis import Redis
from redis.exceptions import RedisError

from app.core.config import settings
from app.core.errors import AppError

_INCREMENT_WITH_TTL = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return {count, redis.call('TTL', KEYS[1])}
"""


def enforce_rate_limit(bucket: str, identity: str, limit: int, window_seconds: int) -> None:
    if not settings.rate_limit_enabled:
        return
    digest = hashlib.sha256(identity.encode()).hexdigest()
    key = f"reposentry:ratelimit:{bucket}:{digest}"
    redis = Redis.from_url(settings.redis_url, socket_connect_timeout=2, socket_timeout=2)
    try:
        count, ttl = redis.eval(_INCREMENT_WITH_TTL, 1, key, max(1, window_seconds))
    except RedisError as exc:
        raise AppError("RATE_LIMIT_UNAVAILABLE", "Abuse protection is temporarily unavailable.", 503) from exc
    finally:
        redis.close()
    if int(count) > max(1, limit):
        raise AppError("RATE_LIMITED", "Too many requests. Try again later.", 429,
                       {"retry_after_seconds": max(1, int(ttl))})


def enforce_ip_rate_limit(request: Request, bucket: str, limit: int, window_seconds: int) -> None:
    ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(bucket, ip, limit, window_seconds)
