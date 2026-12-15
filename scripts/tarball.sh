#!/usr/bin/env bash
# Package a built release binary for TARGET into dist/ with its man page,
# shell completions (which the binary generates itself) and vendor files.
set -euo pipefail

target="$1"
bin_name=arp-scan-rs
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
bin="${CARGO_TARGET_DIR:-target}/$target/release/$bin_name"
name="$bin_name-$version-$target"
stage="dist/$name"

mkdir -p "$stage/completions" "$stage/data"
cp "$bin" README.md LICENSE CHANGELOG.md "$stage/"
cp data/ieee-oui.txt data/mac-vendor.txt scripts/update-oui.sh "$stage/data/"
"$bin" --man > "$stage/$bin_name.1"
"$bin" --completions bash > "$stage/completions/$bin_name.bash"
"$bin" --completions zsh > "$stage/completions/_$bin_name"
"$bin" --completions fish > "$stage/completions/$bin_name.fish"
tar -C dist -czf "dist/$name.tar.gz" "$name"
rm -rf "$stage"
