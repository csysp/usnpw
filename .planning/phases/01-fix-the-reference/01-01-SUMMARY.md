---
phase: 01-fix-the-reference
plan: 01
status: complete
requirements-completed: [FIX-01]
completed: 2026-12-27
---

# Phase 1 Plan 01 Summary

**Usernames no longer carry a counter tag; the in-memory set alone prevents repeats.**

## Evidence

- Lone-character rate over 1,000 single usernames per profile: 0.9% to 6.2% across all 15 profiles, from 100% on the five measured before
- The new fingerprint test fails on all five profiles against the previous code
- 1,500 usernames of 3 to 4 characters contained no duplicates

## Deviations and open points

- Impossible constraints now fail after about 1.7 seconds
- Found while checking: usernames are cut mid-word (FIX-08, plan 01-04)
