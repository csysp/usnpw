#!/usr/bin/env bash
# Writes the software bills of materials, one for each program on each system, into one archive: sbom.sh FOLDER
set -euo pipefail

out="$(realpath "$1")"
cd "$(dirname "$0")/.."
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
folder="$(mktemp -d)"
trap 'rm -rf "$folder"' EXIT
name="usnpw-$version-sbom"
mkdir "$folder/$name"
# Paused: macOS. Add {x86_64,aarch64}-apple-darwin when its package is built again.
for target in {x86_64,aarch64}-pc-windows-msvc {x86_64,aarch64}-unknown-linux-gnu; do
  cargo cyclonedx --quiet --format json --spec-version 1.5 --target "$target"
  for program in cli app; do
    mv "crates/usnpw-$program/usnpw-$program.cdx.json" "$folder/$name/usnpw-$program-$target.cdx.json"
  done
done
rm -f crates/*/usnpw-*.cdx.json
tar -czf "$out/usnpw-sbom.tar.gz" -C "$folder" --owner=0 --group=0 "$name"
