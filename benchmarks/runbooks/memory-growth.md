---
category: memory_leak
---
# Memory growth and out-of-memory kills

## Symptoms

Heap usage climbs after each collection until the container is killed for exceeding its limit.

## Diagnosis

1. Plot heap after collection since the last deploy; a leak can take hours to show.
2. Look for module-level dictionaries or caches with no size limit.

## Fix

Roll back the change that began the growth. Bound the cache.
