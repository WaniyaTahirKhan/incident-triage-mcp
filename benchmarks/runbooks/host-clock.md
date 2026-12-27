---
category: clock_skew
---
# Host clock drift

## Symptoms

Sessions or signatures are rejected as issued in the future or already expired, often from a single host.

## Diagnosis

1. Compare the host clock with a time server.
2. Check whether the time sync daemon is running.

## Fix

Remove the host from rotation and resync its clock.
