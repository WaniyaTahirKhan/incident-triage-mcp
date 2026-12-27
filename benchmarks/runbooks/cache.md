---
category: cache_stampede
---
# Cache stampede

## Symptoms

Many keys expire together, the miss ratio jumps, and identical lookups flood the origin at regular intervals.

## Diagnosis

1. Check whether the expiry time has random jitter.
2. Look for a repeating period equal to the expiry time.

## Fix

Add jitter to expiry and let one caller refresh each key.
