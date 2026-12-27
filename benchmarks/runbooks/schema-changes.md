---
category: schema_mismatch
---
# Schema and code out of step

## Symptoms

Queries fail because a column or table does not exist, soon after a migration.

## Diagnosis

1. Compare the migration with the queries still in use.
2. Confirm deploy order: code must stop using a column before it is dropped.

## Fix

Restore the column, then repeat the change in two steps.
