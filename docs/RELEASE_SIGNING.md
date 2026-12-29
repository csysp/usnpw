# Release signing

Every release comes with a list of **checksums**, and the list with a **signature**. The checksums show that the files arrived whole. The signature shows that the list was made with the release key. Do not use a release that is not signed.

![Import the public key, check the signature of the checksum file, compare the checksum of the download, and only then run it](img/verify-a-download.svg)

> **Note:** this page describes releases from version 0.2.0. Up to v0.1.2 each file has its own `.sha256` and `.sha256.asc` instead. The key is the same.

## The release key

```text
D66F 46CD 542E 6394 33AC 825D C35F 65D0 66AF 9B56
```

Compare this fingerprint with the key you import. It is written here, in the [security policy](../SECURITY.md) and in the source code, so someone who can only replace a release cannot change it unnoticed.

> **Note:** all of these are on GitHub. Whoever takes over the GitHub account could change them together.

## What is published

| File | What it is |
|---|---|
| `usnpw-<version>-<system>...` | the programs |
| `usnpw-<version>-sbom.tar.gz` | bills of materials: every package that each program contains |
| `SHA256SUMS` | the checksums of all of these |
| `SHA256SUMS.asc` | the signature of the checksums |
| `usnpw-release-publickey.asc` | the public key |

Learn more: [the downloads](SETUP.md#download)

## Check a download

Put your download, `SHA256SUMS`, `SHA256SUMS.asc` and `usnpw-release-publickey.asc` into one folder.

1. Import the public key, once, and compare its fingerprint with the one above:

   ```bash
   gpg --import usnpw-release-publickey.asc
   gpg --fingerprint D66F46CD542E639433AC825DC35F65D066AF9B56
   ```

2. Check the signature. You should see `Good signature`:

   ```bash
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

3. Compare the checksum. On Linux you should see `OK`:

   ```bash
   sha256sum --check --ignore-missing SHA256SUMS
   ```

   On macOS too:

   ```bash
   shasum -a 256 --check --ignore-missing SHA256SUMS
   ```

   In PowerShell the sum must be in the list, apart from upper and lower case:

   ```powershell
   Get-FileHash usnpw-0.2.0-windows-x64-setup.exe
   Get-Content SHA256SUMS
   ```

`gpg` also warns that the key is not certified. That means that you have not told it whose key it is. The fingerprint is what counts.

## Check where a file was built

GitHub records which workflow built each file, from which commit. With the [GitHub command](https://cli.github.com) you can check that record:

```bash
gh attestation verify usnpw-0.2.0-linux-x64.deb --repo csysp/usnpw
```

> **Note:** do this in addition to the GPG check, not instead of it. See [what is not covered](#what-is-not-covered).

## Make a release

1. Set the version in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and merge both.
2. Push a tag with the same version, for example `v0.2.0`. [`release-artifacts.yml`](../.github/workflows/release-artifacts.yml) starts.
3. Wait for the **draft** release. Nobody else can see it yet.
4. Download the files from the draft, check them as above and try them.
5. Publish the draft on GitHub.

| Job | What it does |
|---|---|
| `check` | stops if the tag and `Cargo.toml` disagree |
| `test` | runs all tests on Windows, macOS and Linux |
| `package` | builds the packages, then installs and starts each one |
| `release` | writes and signs the checksums, records where the files were built, and drafts the release |

If one job fails, no draft appears. The workflow never changes a release that exists already.

To try the packages without a release, open a pull request that touches the code: [`package.yml`](../.github/workflows/package.yml) builds them and keeps them with the run.

## Secrets the workflow needs

| Secret | Holds | Needed |
|---|---|---|
| `USNPW_GPG_PRIVATE_KEY` | the private key, as ASCII-armored text | yes; without it the workflow fails |
| `USNPW_GPG_PASSPHRASE` | the passphrase of the key | only if the key has one |

Signing stops if the private key does not have the fingerprint in [`packaging/release-key-fingerprint.txt`](../packaging/release-key-fingerprint.txt). To change the key, change that file, this page and `SECURITY.md`.

## What is not covered

- **Windows and macOS do not know the key.** Both show a warning when you first open a download. Only paid certificates from Microsoft's partners and from Apple would change that.
- **The key is kept in GitHub's secrets.** Whoever can change the workflows can sign with it.
- **The signature is classical (RSA).** A future large quantum computer could forge it, and the record of where a file was built.
- **The build record rests on a 256-bit elliptic curve (P-256).** Since December 2026 there are official warnings, without details, that some cryptography in use is weaker than believed. Rely on the GPG signature, and treat the build record as an addition.

Previous: [Performance](PERFORMANCE.md)
