---
category: dependency_upgrade
---
# Breaking package upgrade

## Symptoms

A process crashes at startup with ImportError or a missing symbol after a package version changed.

## Diagnosis

1. Compare lock files or requirements between releases.
2. Read the changelog for the new major version.

## Fix

Pin the previous version and upgrade separately.
