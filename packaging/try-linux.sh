#!/usr/bin/env bash
# Tries the installed .deb package and the archive in dist/.
set -euo pipefail

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
folder="$(mktemp -d)"
tar -xzf dist/*.tar.gz -C "$folder"

for command in /usr/bin/usnpw "$folder"/*/usnpw; do
  test "$("$command" --version)" = "usnpw $version"
  test "$("$command" -l 40 | tr -d '\n' | wc -m)" -eq 40
done
for app in /usr/bin/usnpw-app "$folder"/*/usnpw-app; do
  # 124 means that the app was still open when its time was up.
  xvfb-run -a timeout 5 "$app" && status=0 || status=$?
  test "$status" -eq 124
done
echo "The packages work."
