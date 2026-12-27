---
category: traffic_spike
---
# Traffic beyond capacity

## Symptoms

Request volume from real users is far above normal, the autoscaler is at its maximum and requests are dropped.

## Diagnosis

1. Compare volume with the same hour last week.
2. Check referrers for a campaign, and rule out repeat attempts from an internal caller.

## Fix

Raise the replica maximum, serve cached pages and shed low-priority work.
