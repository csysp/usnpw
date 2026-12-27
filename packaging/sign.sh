#!/usr/bin/env bash
# Signs the checksum file of a release: sign.sh FOLDER
# Reads the private key from USNPW_GPG_PRIVATE_KEY and its passphrase, if any, from USNPW_GPG_PASSPHRASE.
set -euo pipefail

expected="$(cat "$(dirname "$0")/release-key-fingerprint.txt")"
cd "$1"

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all; rm -rf "$GNUPGHOME"' EXIT

if [[ -z "${USNPW_GPG_PRIVATE_KEY:-}" ]]; then
  echo "USNPW_GPG_PRIVATE_KEY is not set, so the release cannot be signed." >&2
  exit 1
fi
gpg --batch --quiet --import <<<"$USNPW_GPG_PRIVATE_KEY"
actual="$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')"
if [[ "$actual" != "$expected" ]]; then
  echo "The signing key is $actual, but users are told to expect $expected." >&2
  exit 1
fi

gpg --batch --pinentry-mode loopback --passphrase-fd 3 --local-user "$expected" \
  --detach-sign --armor --output SHA256SUMS.asc SHA256SUMS 3<<<"${USNPW_GPG_PASSPHRASE:-}"
gpg --batch --armor --export "$expected" >usnpw-release-publickey.asc
gpg --batch --verify SHA256SUMS.asc SHA256SUMS
