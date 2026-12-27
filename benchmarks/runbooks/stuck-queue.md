---
category: poison_message
---
# Queue blocked by one bad message

## Symptoms

Queue depth rises while the same message fails to decode and is delivered again and again.

## Diagnosis

1. Look for one message id repeated across errors.
2. Check for a dead-letter queue and a delivery limit.

## Fix

Move the message to a dead-letter queue and set a maximum delivery count.
