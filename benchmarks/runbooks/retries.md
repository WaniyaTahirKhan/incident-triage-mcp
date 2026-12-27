---
category: retry_storm
---
# Retry storm

## Symptoms

A service receives many times its normal requests, mostly repeat attempts from one caller.

## Diagnosis

1. Find the caller with the highest attempt count.
2. Check its attempt limit and backoff. The caller is the origin, not the overloaded service.

## Fix

Restore backoff with jitter and cap attempts. Shed repeat attempts first.
