#!/usr/bin/env bash
# Tries the archive and the disk image in dist/.
set -euo pipefail

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
folder="$(mktemp -d)"
tar -xzf dist/*.tar.gz -C "$folder"
command="$(echo "$folder"/*/usnpw)"
lipo "$command" -verify_arch arm64 x86_64
test "$("$command" --version)" = "usnpw $version"
test "$("$command" -l 40 | tr -d '\n' | wc -m | tr -d ' ')" -eq 40

# macOS can hold on to the image for a moment after the app has stopped.
eject() {
  for _ in {1..10}; do
    if hdiutil detach -quiet "$folder/image"; then return; fi
    sleep 1
  done
  hdiutil detach -force "$folder/image"
}
hdiutil attach -quiet -nobrowse -mountpoint "$folder/image" dist/*.dmg
trap eject EXIT
lipo "$folder/image/USnPw.app/Contents/MacOS/usnpw-app" -verify_arch arm64 x86_64
codesign --verify --strict "$folder/image/USnPw.app"
"$folder/image/USnPw.app/Contents/MacOS/usnpw-app" &
app=$!
sleep 5
kill "$app"  # fails if the app has already stopped
wait "$app" || true
echo "The packages work."
