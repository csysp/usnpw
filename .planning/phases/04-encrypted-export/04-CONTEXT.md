# Phase 4: Encrypted export - Context

**Status:** Ready for planning

<domain>
Write results to a passphrase-encrypted `age` file, and read one back. Export only: no vault, no editing or searching of saved entries (owner decision, 2026-12-27).
</domain>

<decisions>
- The `age` crate does all encryption. Nothing here designs a format.
- The scrypt work factor is fixed at 18, the reference tool's default, instead of tuned to the machine. A file from a fast desktop then opens on a slow laptop. Files asking for more than 20 (1 GiB of memory) are refused.
- The file holds exactly what would have been printed, so `--json` and `--show-meta` apply.
- The passphrase comes from a prompt or standard input, never an argument, which other users could see in the process list. Leaving the prompt blank generates one. Under 12 characters is refused.
- An existing file is never replaced.
- Decryption prints nothing until the whole file has been verified.
</decisions>
