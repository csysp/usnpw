---
phase: 01-fix-the-reference
plan: 04
status: complete
requirements-completed: [FIX-08]
completed: 2026-12-27
---

# Phase 1 Plan 04 Summary

**Overlong usernames are rejected instead of cut, and lengths spread evenly.**

## Evidence

- Reddit usernames of exactly 16 characters: 14%, from 45%
- Batches of 20 work for every limit tested from 5 characters up

## Deviations and open points

- Limits of 3 or 4 characters now fail after about 1.2 seconds. No scheme can build a name that short; before, they printed fragments.
