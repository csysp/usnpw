---
phase: 05-desktop-app
plan: 02
status: complete
requirements-completed: [GUI-01, GUI-02, GUI-03, GUI-04]
completed: 2026-12-27
---

# Phase 5 Plan 02 Summary

- Eight tests drive the real window through its accessibility tree, and two more need a desktop
- On Linux, the accessibility bus listed every control by name and read a hidden password as "hidden"
- Tab reached every control on the longest page, and the page scrolled to follow
- The running app opened only local sockets. No networking crate is built on the three systems
- `usnpw-app` denies unsafe code where the other crates forbid it, because Slint's generated code needs it
- Not checked by a person: VoiceOver, Narrator, file dialogs, and Quit on macOS
