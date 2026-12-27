---
category: bad_config
---
# Bad configuration change

## Symptoms

Behaviour changes sharply without a code change: a wrong host or environment, a wrong unit, or a deadline far too short.

## Diagnosis

1. List commits touching settings files shortly before the errors began.
2. Check units (seconds or milliseconds) and environment names (staging or production).

## Fix

Revert the settings change and add validation at startup.
