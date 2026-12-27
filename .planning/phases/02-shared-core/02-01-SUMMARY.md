---
phase: 02-shared-core
plan: 01
status: complete
requirements-completed: [CORE-01, CORE-02, CORE-03, CORE-04, CORE-05]
completed: 2026-12-27
---

# Phase 2 Plan 01 Summary

**`usnpw-core` generates everything the Python tool does and matches it on 452 shared vectors.**

## Evidence

- 28 unit tests and the reference test pass; the lint is clean
- Username length, separators, digits, capitals and scheme mix match Python over 3,000 names on each of three platforms
- Type-checks for Windows x64, macOS arm64 and x64, and Linux arm64; tests have run on Linux x64 only

## Deviations and open points

- The plan was written up alongside the work, not before it
- `crock32check` keeps the Python behaviour until the owner decides whether to follow Crockford
- Usernames are capped at 100,000 per request; Python has no cap
- Wiping covers buffers the core owns. Hash results pass through the stack, which is not wiped
- One syllable that formed an offensive word was removed from both vocabularies
