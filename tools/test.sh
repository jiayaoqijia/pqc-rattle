#!/bin/sh
# Builds everything with rustc and runs every test.
# usage: tools/test.sh [rounds of damaged input, 16 by default]
set -eu
cd "$(dirname "$0")/.."
cargo build --release --locked
bin=${CARGO_TARGET_DIR:-target}/release
"$bin/hashes" vectors/hashes.txt
for t in mlkem mldsa slhdsa lms xmss falcon frodo ntru ntruprime hqc \
    x25519 hybrid lean blake2 bonsai shrincs wotsc lamport winternitz uov \
    raccoong; do
    "$bin/$t-kat" "vectors/$t.txt"
done
"$bin/mlkem-kat" vectors/mlkem_wycheproof.txt
"$bin/mldsa-kat" vectors/mldsa_wycheproof.txt
"$bin/mlkem-kat" vectors/kyber.txt
"$bin/slhdsa-kat" vectors/slhdsa_starknet.txt
"$bin/xmss-kat" vectors/xmssmt.txt
"$bin/ntruprime-kat" vectors/sntrup4591761.txt
"$bin/x25519-kat" vectors/x25519_wycheproof.txt
"$bin/tour" > /dev/null
echo "tour: every example works"
"$bin/hostile" "${1:-16}"
