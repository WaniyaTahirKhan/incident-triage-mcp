---
category: upstream_rate_limit
---
# Provider rate limit reached

## Symptoms

A provider answers 429 Too Many Requests, often with a retry-after header, or reports that a quota is exceeded.

## Diagnosis

1. Compare our send rate with the contracted quota.
2. Check that clients respect retry-after.

## Fix

Slow the sender, queue the remainder, and ask the provider for a higher quota.
