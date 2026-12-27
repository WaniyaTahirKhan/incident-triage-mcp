---
category: code_regression
---
# Errors after a code release

## Symptoms

A new exception type with a stack trace appears within minutes of a release.

## Diagnosis

1. Match the file and line in the trace to recent diffs.
2. Check for unhandled None or missing attributes.

## Fix

Roll the release back, then fix forward with a test.
