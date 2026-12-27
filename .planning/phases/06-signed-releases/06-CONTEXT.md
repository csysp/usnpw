# Phase 6: Signed releases - Context

**Status:** Ready for planning

<domain>
Installable packages of the command and the desktop app for four systems, with checksums, a signature, build provenance and bills of materials.
</domain>

<decisions>
- The Rust programs replace the Python ones in releases, from version 0.2.0.
- The workflow stops at a draft. A person tries the packages and publishes them.
- The signing key stays the one every release has used. Its fingerprint is in the repository, and signing refuses any other key.
- Packaging runs on pull requests too, without access to secrets.
- No package for Intel Macs: the owner agreed to skip it, because GitHub did not provide a machine for the build.
- Paid Windows and Apple certificates are the owner's decision. Until then the setup page explains the warnings.
</decisions>
