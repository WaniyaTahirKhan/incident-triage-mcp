---
category: disk_full
---
# Disk or volume full

## Symptoms

Writes fail with ENOSPC or `No space left on device`, usually after volume usage warnings.

## Diagnosis

1. Find the largest directories on the volume.
2. Check for a raised log level or disabled log rotation.

## Fix

Remove or rotate old logs, restore the log level, and restart writers.
