---
phase: 03-command-line-and-agents
plan: 03
status: complete
requirements-completed: [AGT-01, AGT-02, AGT-03, AGT-04, AGT-05]
completed: 2026-12-27
---

# Phase 3 Plan 03 Summary

- The official Python SDK client works over 2026-07-28 and over the older handshake, and the password was absent from its replies
- Replies validate against the official 2026-07-28 schema
- A system call trace shows no socket when delivering to a folder, and only the local display socket for the clipboard
- Delivery to the clipboard or a folder, never to the agent, is the recommended default. The owner has not confirmed it
