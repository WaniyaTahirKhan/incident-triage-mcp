---
category: slow_query
---
# Slow database query

## Symptoms

Statements take seconds and plans show a sequential scan over a large table. Callers may run short of connections as a side effect.

## Diagnosis

1. Read the plan for the slow statement.
2. Look for a dropped or missing index in recent migrations.

## Fix

Recreate the index concurrently.
