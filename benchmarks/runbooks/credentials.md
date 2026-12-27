---
category: auth_failure
---
# Service credential rejected

## Symptoms

Requests to a provider fail with 401 Unauthorized or 403 after a credential was rotated, revoked or lapsed.

## Diagnosis

1. Compare the credential version in the vault with the version the process loaded at boot.
2. Check the rotation schedule.

## Fix

Restart to load the current credential, and reload on rotation.
