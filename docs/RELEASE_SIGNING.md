# Release signing

Every published file comes with a **checksum**, and every checksum file with a **signature**. The checksum shows that a file arrived whole. The signature shows that the checksum was made with the release key. Do not use a release that is not signed.

![Import the public key, check the signature of the checksum file, compare the checksum of the download, and only then run it](img/verify-a-download.svg)

## What is published

| File | What it is |
|---|---|
| `<artifact>` | the program |
| `<artifact>.sha256` | its SHA-256 checksum |
| `<artifact>.sha256.asc` | the signature of the checksum file |
| `usnpw-release-publickey.asc` | the public key that checks the signatures |

> **Note:** published downloads are the Python version, for Windows only.

Learn more: [the downloads](SETUP.md#download-for-windows)

## Check a download

Put the four files into one folder. The file names below are examples, with `usnpw-windows-cli.exe` as the artifact.

1. Import the public key, once:

   ```bash
   gpg --import usnpw-release-publickey.asc
   ```

2. Check the signature of the checksum file. You should see `Good signature`:

   ```bash
   gpg --verify usnpw-windows-cli.exe.sha256.asc usnpw-windows-cli.exe.sha256
   ```

3. Compare the checksum of the program. In PowerShell the two sums must be the same, apart from upper and lower case:

   ```powershell
   Get-FileHash usnpw-windows-cli.exe -Algorithm SHA256
   Get-Content usnpw-windows-cli.exe.sha256
   ```

   On Linux you should see `OK`:

   ```bash
   sha256sum -c usnpw-windows-cli.exe.sha256
   ```

`gpg` also warns that the key is not certified. That means that you have not said yet whose key it is.

> **Note:** the public key comes from the same place as the files. A good signature shows that they were signed with that key, not who holds it. Keep the key from your first download: a later release signed with another one deserves a question.

## How a release is signed

The workflow [`release-artifacts.yml`](../.github/workflows/release-artifacts.yml) runs when a version tag is pushed.

1. The job `binaries` builds the programs on Windows, tries the installer and writes the checksums with `tools/release.py`.
2. The job `sign` signs each checksum file and exports the public key. Both are in the workflow artifact `usnpw-signatures`.
3. The job `publish-release` puts everything into the release.

If one job fails, the next does not start. A run started by hand builds and signs but publishes only from a tag.

## Secrets the workflow needs

| Secret | Holds | Needed |
|---|---|---|
| `USNPW_GPG_PRIVATE_KEY` | the private key, as ASCII-armored text | yes; without it the workflow fails |
| `USNPW_GPG_PASSPHRASE` | the passphrase of the key | only if the key has one |

Previous: [Performance](PERFORMANCE.md)
