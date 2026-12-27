---
category: connection_pool_exhaustion
---
# Database connection pool exhausted

## Symptoms

Callers wait for a connection, then fail with pool limit or checkout timeout errors. Active connections sit at the maximum with none idle.

## Diagnosis

1. Compare active connections with the pool size.
2. Look for code that takes a connection without returning it: a missing `with`, `close` or `finally`.
3. If another service is slow while transactions are open, treat that service as the origin.

## Fix

Roll back the leaking change. Restart instances to free connections. Raising the pool size only buys time.
