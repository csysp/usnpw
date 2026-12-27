# Phase 1: Fix the reference - Context

**Gathered:** 2026-12-27
**Status:** Ready for planning

<domain>
## Phase Boundary

Repair the seven reproduced defects in the Python tool. No new features and no new language.

</domain>

<decisions>
## Implementation Decisions

### Usernames
- **D-01:** Remove the tag instead of disguising it. Duplicate prevention moves to the in-memory set that already exists.
- **D-02:** Delete `username_stream_state.py` and the tests that only describe tag behaviour.

### Passwords
- **D-03:** Weak settings warn on stderr and still work, so scripts keep running and stdout stays clean.
- **D-04:** The threshold is 75 bits, where the existing scale moves from "weak" to "good".

### Builds
- **D-05:** Restore Linux and macOS in the CI matrix. Leave the publishing workflow for Phase 6, because it changes what the public can download.

</decisions>

<canonical_refs>
## Canonical References

- `.planning/codebase/CONCERNS.md` — evidence for each defect
- `CONTRIBUTING.md` — uniqueness changes need threat-model notes

</canonical_refs>

<code_context>
## Existing Code Insights

- `generate_unique()` already accepts a set of used names, so it can replace `generate_stream_unique()`

</code_context>

<deferred>
## Deferred Ideas

- Class-guaranteed passwords, honest entropy labels and the Crockford question move to Phases 2 and 3

</deferred>

---

*Phase: 01-fix-the-reference*
*Context gathered: 2026-12-27*
