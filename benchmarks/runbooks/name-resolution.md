---
category: dns_failure
---
# DNS resolution failing

## Symptoms

Lookups fail with ENOTFOUND, SERVFAIL or `getaddrinfo` errors while the target itself is healthy.

## Diagnosis

1. Query the resolver directly from an affected host.
2. Check whether several services fail to resolve names at once.

## Fix

Fail over to the secondary resolver.
