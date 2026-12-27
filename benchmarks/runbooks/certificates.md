---
category: expired_certificate
---
# TLS certificate expired

## Symptoms

TLS handshakes start failing at one exact moment, with errors saying the certificate has expired.

## Diagnosis

1. Read notAfter on the certificate being presented.
2. Check whether automatic renewal ran.

## Fix

Issue and install a new certificate. Alert 30 days before expiry.
