# Phase 7: More downloads (0.2.1) - Context

**Status:** In progress. The owner published 0.2.0 first, as decided

<domain>
Ready-made downloads for the systems 0.2.0 leaves out, easy to find from the README. Version 0.2.0 already has them for Windows x64, Macs with an Apple chip, and Linux x64 and ARM. No new features.
</domain>

<decisions>
- One Mac download for both kinds of Mac (a universal program). One Mac machine builds both halves, so Intel support no longer waits for a second machine.
- The Intel half is tried on a machine with an Intel processor (`macos-15-intel`). GitHub's shortage message named only its ARM Macs. If no machine is free, the Mac download ships with its Apple half only.
- Windows on ARM gets its own build, from `windows-11-arm`. The x64 build is expected to run there too, through Windows' own translation, but nobody has tried it.
- File names without a version, so that links to the latest release stay the same.
- A release no longer builds or tests the old Python programs, which it does not ship. That takes two of its four Mac jobs away.
- macOS is paused in CI and releases for now (owner decision), because GitHub is short of Macs. So 0.2.1 has no Mac files, and Mac users stay on 0.2.0. To resume, search for `Paused: macOS` in `.github` and `packaging`.
- Not in 0.2.1: winget, Homebrew and Flathub (REL-05). They need a published release first, and accounts or approvals outside this repository.
</decisions>

<open_questions>
- Paid Windows and Apple certificates. Without them both systems warn before the first start.
- Is an .rpm package for Fedora and openSUSE wanted? The .tar.gz file works there already.
</open_questions>
