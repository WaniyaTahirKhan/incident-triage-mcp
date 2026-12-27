---
category: lock_contention
---
# Database deadlocks and lock waits

## Symptoms

Transactions are rolled back with `deadlock detected`, or wait a long time for a row lock.

## Diagnosis

1. Read which processes block one another.
2. Check that every code path locks rows in the same order.

## Fix

Restore a consistent lock order and keep transactions short.
