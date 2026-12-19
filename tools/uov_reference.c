/*
 * Makes UOV test vectors with the reference implementation.
 *
 * usage: uov_reference <cases>
 *
 * Build it inside a checkout of https://github.com/pqov/pqov (commit
 * 7409e03), once for each parameter set:
 *
 *   for set in OV256_119_45 OV16_160_64 OV256_193_72 OV256_259_96; do
 *       gcc -O3 -D_$set -D_OV_PKC -D_NIST_KAT_ -Isrc -Isrc/ref -Iutils \
 *           -Iutils/nistkat -o uov_reference uov_reference.c src/[a-z]*.c \
 *           src/ref/[a-z]*.c utils/[a-z]*.c utils/nistkat/rng.c -lcrypto
 *       ./uov_reference 10
 *   done > uov.txt
 *
 * The cases are the first ones of the known-answer files whose digests are in
 * the SHA256SUMS of that repository: same seeds, messages, keys and
 * signatures. Keys are printed as digests. The damaged signatures and public
 * keys are ours, and the program stops unless the reference refuses them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "ov.h"
#include "ov_keypair.h"
#include "rng.h"
#include "utils_hash.h"

static void hex(const char *name, const unsigned char *v, size_t len)
{
    printf("%s = ", name);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", v[i]);
    }
    printf("\n");
}

static void digest(const char *name, const unsigned char *v, size_t len)
{
    unsigned char out[32];
    hash_ctx h;
    hash_init(&h);
    hash_update(&h, v, len);
    hash_final_digest(out, sizeof out, &h);
    hex(name, out, sizeof out);
}

static void must(int ok, const char *what, int count)
{
    if (!ok) {
        fprintf(stderr, "case %d: %s\n", count, what);
        exit(1);
    }
}

static const char header[] =
    "# UOV, made by tools/uov_reference.c with the reference implementation\n"
    "# https://github.com/pqov/pqov at commit 7409e03 (CC0 or Apache-2.0).\n"
    "#\n"
    "# The first cases of each set's known-answer file, whose digest is in the\n"
    "# SHA256SUMS of that repository. The keys are too large to store: pk,\n"
    "# expanded_pk and sk are the first 32 bytes of SHAKE256 of the compressed\n"
    "# public key, of the expanded one and of the expanded secret key. The random\n"
    "# bytes come from seed, as in NIST's generator: 32 for the key, then 16 of\n"
    "# salt. The reference refuses the three bad signatures, and the good one\n"
    "# under the compressed public key with bit bad_pk_bit flipped.\n";

int main(int argc, char **argv)
{
    int cases = argc > 1 ? atoi(argv[1]) : 10;
    const char *set = _GFSIZE == 16 ? "uov-Is" : _PUB_M == 45 ? "uov-Ip" : _PUB_M == 72 ? "uov-III" : "uov-V";
    if (_PUB_M == 45) {
        printf("%s", header);
    }
    unsigned char first[48], (*seeds)[48] = malloc(48 * cases);
    unsigned char **msgs = malloc(cases * sizeof *msgs);
    for (int i = 0; i < 48; i++) {
        first[i] = i;
    }
    randombytes_init(first, NULL, 256);
    for (int c = 0; c < cases; c++) {
        msgs[c] = malloc(33 * (c + 1));
        randombytes(seeds[c], 48);
        randombytes(msgs[c], 33 * (c + 1));
    }
    cpk_t *cpk = malloc(sizeof *cpk);
    pk_t *pk = malloc(sizeof *pk), *pk2 = malloc(sizeof *pk2);
    sk_t *sk = malloc(sizeof *sk), *sk2 = malloc(sizeof *sk2);
    for (int c = 0; c < cases; c++) {
        unsigned char sk_seed[LEN_SKSEED], sig[OV_SIGNATUREBYTES], bad[OV_SIGNATUREBYTES];
        size_t mlen = 33 * (c + 1);
        randombytes_init(seeds[c], NULL, 256);
        randombytes(sk_seed, sizeof sk_seed);
        must(generate_keypair_pkc(cpk, sk, sk_seed) == 0, "key generation failed", c);
        // The classic form is the same key with P1 and P2 written out.
        must(generate_keypair(pk, sk2, sk_seed) == 0, "key generation failed", c);
        must(memcmp(sk, sk2, sizeof *sk) == 0, "secret keys differ", c);
        must(expand_pk(pk2, cpk) == 0 && memcmp(pk, pk2, sizeof *pk) == 0, "public keys differ", c);
        must(ov_sign(sig, sk, msgs[c], mlen) == 0, "signing failed", c);
        must(ov_expand_and_verify(msgs[c], mlen, sig, cpk) == 0, "signature refused", c);
        must(ov_verify(msgs[c], mlen, sig, pk) == 0, "signature refused", c);

        printf("\nset = %s\ncount = %d\n", set, c);
        hex("seed", seeds[c], 48);
        hex("msg", msgs[c], mlen);
        digest("pk", (unsigned char *)cpk, sizeof *cpk);
        digest("expanded_pk", (unsigned char *)pk, sizeof *pk);
        digest("sk", (unsigned char *)sk, sizeof *sk);
        hex("sig", sig, sizeof sig);
        // One flipped bit in the vinegar, the oil and the salt.
        size_t at[3] = {(7 * c + 3) % _V_BYTE, _V_BYTE + (5 * c) % _O_BYTE, _PUB_N_BYTE + c % _SALT_BYTE};
        const char *names[3] = {"bad_vinegar", "bad_oil", "bad_salt"};
        for (int i = 0; i < 3; i++) {
            memcpy(bad, sig, sizeof sig);
            bad[at[i]] ^= 1 << ((c + i) % 8);
            must(ov_expand_and_verify(msgs[c], mlen, bad, cpk) != 0, "damaged signature accepted", c);
            must(ov_verify(msgs[c], mlen, bad, pk) != 0, "damaged signature accepted", c);
            hex(names[i], bad, sizeof bad);
        }
        // One flipped bit in the compressed public key, by turns in the seed
        // and in P3. There a bit does not matter if one of its oil variables
        // is 0 in this signature, so go on until the reference refuses.
        size_t bit = c % 2 ? 8 * LEN_PKSEED + 1009 * c : 5 * c % (8 * LEN_PKSEED);
        for (;; bit += 8 * _O_BYTE) {
            ((unsigned char *)cpk)[bit / 8] ^= 1 << (bit % 8);
            if (ov_expand_and_verify(msgs[c], mlen, sig, cpk) != 0) {
                break;
            }
            ((unsigned char *)cpk)[bit / 8] ^= 1 << (bit % 8);
        }
        printf("bad_pk_bit = %zu\n", bit);
    }
    return 0;
}
