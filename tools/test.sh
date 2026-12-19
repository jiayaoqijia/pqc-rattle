#!/bin/sh
# Builds everything with rustc and runs every test.
# usage: tools/test.sh [rounds of damaged input, 16 by default]
set -eu
cd "$(dirname "$0")/.."
cargo build --release --locked
bin=${CARGO_TARGET_DIR:-target}/release
"$bin/hashes" vectors/hashes.txt
for t in mlkem mldsa slhdsa lms xmss falcon frodo ntru ntruprime hqc; do
    "$bin/$t-kat" "vectors/$t.txt"
done
"$bin/mlkem-kat" vectors/mlkem_wycheproof.txt
"$bin/mldsa-kat" vectors/mldsa_wycheproof.txt
"$bin/xmss-kat" vectors/xmssmt.txt
"$bin/hostile" "${1:-16}"
