/*
 * Makes Raccoon-G-44 test vectors with the implementation in libdogecoin.
 *
 * usage: raccoong_reference <cases> > raccoong.txt
 *
 * Build it inside a checkout of
 * https://github.com/dogecoinfoundation/libdogecoin (commit bf3f9df), with
 * GMP and MPFR installed:
 *
 *   gcc -O2 -ffp-contract=off -I. -Iinclude -Isrc/raccoon_g \
 *       -o raccoong_reference raccoong_reference.c \
 *       src/raccoon_g/{polyr,ntt,gaussian,keygen_kdf,shake256}.c \
 *       src/sha2.c src/ctaes.c src/mem.c -lmpfr -lgmp -lm
 *
 * Cases 0 to 2 have the inputs of the key pair, signature and child key in
 * test/data there, which come from the Python code that libdogecoin ports, and
 * the program stops unless it gets the same ones. The other inputs, the damage
 * and the two signatures next to the norm bound are ours.
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gaussian.h"
#include "shake256.h"

/* Signing with masks that are `stretch` / 1024 times as large. */
static int64_t stretch = 1024;

static dogecoin_bool stretched(int64_t *out, size_t n, uint32_t lg, const uint8_t *seed, size_t len)
{
    if (!gaussian_sample_seed(out, n, lg, seed, len)) {
        return false;
    }
    for (size_t i = 0; i < n && lg == RACCOONG_GAUSS_LG_SIGMA2_DEFAULT * 2; i++) {
        out[i] = out[i] / 1024 * stretch + out[i] % 1024 * stretch / 1024;
    }
    return true;
}

/* Included for the sake of its norm, which is static. */
#define gaussian_sample_seed stretched
#include "src/raccoon_g/thrc.c"

#include "test/data/raccoong_hd_derive_vectors.h"
#include "test/data/raccoong_keypair_vectors.h"
#include "test/data/raccoong_sign_vectors.h"

/* Only for signing without given random bytes, which this does not do. */
dogecoin_bool dogecoin_random_bytes(uint8_t *buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

#define PK RACCOONG_PK_BYTES
#define SK RACCOONG_SK_BYTES
#define SIG RACCOONG_SIG_BYTES
#define H_AT (32 + 7 * 9 * 256)

static void hex(const char *name, const uint8_t *v, size_t len)
{
    printf("%s = ", name);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", v[i]);
    }
    printf("\n");
}

static void digest(const char *name, const uint8_t *v, size_t len)
{
    uint8_t out[32];
    shake256(out, sizeof out, v, len);
    hex(name, out, sizeof out);
}

static void must(int ok, const char *what, int count)
{
    if (!ok) {
        fprintf(stderr, "case %d: %s\n", count, what);
        exit(1);
    }
}

static void sign(uint8_t *sig, const uint8_t *sk, const uint8_t *msg, size_t mlen, const uint8_t *random, int c)
{
    size_t len = SIG;
    must(thrc_sign_with_random(sk, SK, msg, mlen, random, sig, &len) && len == SIG, "signing failed", c);
}

static void refused(const uint8_t *pk, const uint8_t *msg, size_t mlen, const uint8_t *sig, int c)
{
    must(!thrc_verify(pk, PK, msg, mlen, sig, SIG), "damage not noticed", c);
}

/* Adds q to the 7-byte number at b. */
static void add_q(uint8_t *b)
{
    uint64_t x = 0;
    for (int i = 0; i < 7; i++) {
        x |= (uint64_t)b[i] << (8 * i);
    }
    x += RACCOONG_Q;
    for (int i = 0; i < 7; i++) {
        b[i] = (uint8_t)(x >> (8 * i));
    }
}

static const char header[] =
    "# Raccoon-G-44, made by tools/raccoong_reference.c with the implementation in\n"
    "# https://github.com/dogecoinfoundation/libdogecoin at commit bf3f9df (MIT).\n"
    "#\n"
    "# Cases 0 to 2 contain the vectors in that repository's test/data, made by the\n"
    "# Python code p-11/lattice-hd-wallets: the key pair of case 0, the signature of\n"
    "# case 1, and the child keys of case 2. How an index and a chain code give a\n"
    "# child is libdogecoin's own.\n"
    "#\n"
    "# Keys and signatures are too large to store: pk, sk, sig and child_* are the\n"
    "# first 32 bytes of their SHAKE256. child_pk and child_sk are for index, and\n"
    "# child_hard_pk and child_hard_sk for index + 2^31. The reference refuses the\n"
    "# signature with one of the bits bad_hash_bit, bad_z_bit or bad_h_bit flipped,\n"
    "# counted from the start of that part, and under the public key with bit\n"
    "# bad_pk_bit flipped. It also refuses numbers that are not reduced: with q\n"
    "# added to coefficient `unreduced` of z or t, or 2048 to that of h.\n"
    "#\n"
    "# The two records at the end, with a whole signature, are made with masks that\n"
    "# are too large. Both satisfy the equation, but only the first is short enough.\n";

int main(int argc, char **argv)
{
    int cases = argc > 1 ? atoi(argv[1]) : 10;
    static uint8_t pk[PK], sk[SK], sig[SIG], bad[SIG], badpk[PK], cpk[PK], csk[SK], cpk2[PK];
    shake256_ctx rng;
    shake256_init(&rng);
    shake256_absorb(&rng, (const uint8_t *)"raccoong test vectors", 21);
    shake256_finalize(&rng);
    printf("%s", header);

    for (int c = 0; c < cases; c++) {
        uint8_t seed[32], random[32], chain[32], msg[4096], pick[16];
        uint32_t index;
        size_t mlen = c == 3 ? 0 : 33 * (size_t)c;
        mlen = c < 3 ? RACCOONG_SIGN_MSG_LEN : mlen;
        must(mlen <= sizeof msg, "too many cases", c);
        shake256_squeeze(&rng, seed, 32);
        shake256_squeeze(&rng, random, 32);
        shake256_squeeze(&rng, chain, 32);
        shake256_squeeze(&rng, msg, mlen);
        shake256_squeeze(&rng, pick, 16);
        memcpy(&index, pick, 4);
        index &= 0x7fffffff;
        if (c == 0) {
            memcpy(seed, raccoong_keypair_seed, 32);
        } else if (c == 1) {
            memcpy(seed, kRaccoongSignKgSeed, 32);
            memcpy(random, kRaccoongSignMasterRandom, 32);
            memcpy(msg, kRaccoongSignMsg, mlen);
        } else if (c == 2) {
            memcpy(seed, raccoong_hd_seed, 32);
            memcpy(chain, raccoong_hd_chaincode, 32);
            index = RACCOONG_HD_INDEX;
        }

        must(thrc_keygen_from_seed(seed, pk, PK, sk, SK), "key generation failed", c);
        sign(sig, sk, msg, mlen, random, c);
        must(thrc_verify(pk, PK, msg, mlen, sig, SIG), "signature refused", c);
        if (c == 0) {
            must(!memcmp(pk, raccoong_keypair_pk, PK) && !memcmp(sk, raccoong_keypair_sk, SK), "other key", c);
        } else if (c == 1) {
            must(!memcmp(sig, kRaccoongSignExpectedSig, SIG), "other signature", c);
        } else if (c == 2) {
            must(!memcmp(pk, raccoong_hd_parent_pk, PK) && !memcmp(sk, raccoong_hd_parent_sk, SK), "other key", c);
        }

        printf("\ncount = %d\n", c);
        hex("seed", seed, 32);
        digest("pk", pk, PK);
        digest("sk", sk, SK);
        hex("msg", msg, mlen);
        hex("random", random, 32);
        digest("sig", sig, SIG);

        hex("chain_code", chain, 32);
        printf("index = %u\n", index);
        must(thrc_hd_derive_priv(sk, SK, pk, PK, chain, index, false, csk, SK, cpk, PK), "no child", c);
        must(thrc_hd_derive_pub(pk, PK, chain, index, cpk2, PK), "no child", c);
        must(!memcmp(cpk, cpk2, PK), "child keys differ", c);
        must(c != 2 || (!memcmp(cpk, raccoong_hd_nh_child_pk, PK) && !memcmp(csk, raccoong_hd_nh_child_sk, SK)),
             "other child", c);
        digest("child_pk", cpk, PK);
        digest("child_sk", csk, SK);
        must(thrc_hd_derive_priv(sk, SK, pk, PK, chain, index, true, csk, SK, cpk, PK), "no child", c);
        must(!thrc_hd_derive_pub(pk, PK, chain, index | 0x80000000, cpk2, PK), "hardened child", c);
        must(c != 2 || (!memcmp(cpk, raccoong_hd_h_child_pk, PK) && !memcmp(csk, raccoong_hd_h_child_sk, SK)),
             "other child", c);
        digest("child_hard_pk", cpk, PK);
        digest("child_hard_sk", csk, SK);

        const char *names[3] = {"bad_hash_bit", "bad_z_bit", "bad_h_bit"};
        const size_t from[4] = {0, 32, H_AT, SIG};
        for (int i = 0; i < 3; i++) {
            uint32_t bit;
            memcpy(&bit, pick + 4 * i + 4, 4);
            bit %= 8 * (from[i + 1] - from[i]);
            memcpy(bad, sig, SIG);
            bad[from[i] + bit / 8] ^= 1 << (bit % 8);
            refused(pk, msg, mlen, bad, c);
            printf("%s = %u\n", names[i], bit);
        }
        uint32_t at = (1009 * c + 5) % (9 * 256), bit = 8 * (16 + 7 * at) + 40;
        bit = c % 2 ? bit : bit % 128;
        memcpy(badpk, pk, PK);
        badpk[bit / 8] ^= 1 << (bit % 8);
        refused(badpk, msg, mlen, sig, c);
        printf("bad_pk_bit = %u\n", bit);

        memcpy(bad, sig, SIG);
        add_q(bad + 32 + 7 * at);
        refused(pk, msg, mlen, bad, c);
        memcpy(bad, sig, SIG);
        bad[H_AT + 2 * at + 1] += 2048 >> 8;
        refused(pk, msg, mlen, bad, c);
        memcpy(badpk, pk, PK);
        add_q(badpk + 16 + 7 * at);
        refused(badpk, msg, mlen, sig, c);
        printf("unreduced = %u\n", at);
    }

    /* The key and the message are still those of the last case. The norm of a
     * signature varies, so try until two are within 0.1 % of the bound. */
    uint8_t seed[32], msg[32], random[32];
    shake256_squeeze(&rng, seed, 32);
    shake256_squeeze(&rng, msg, 32);
    must(thrc_keygen_from_seed(seed, pk, PK, sk, SK), "key generation failed", cases);
    for (int want = 1; want >= 0; want--) {
        double norm;
        do {
            uint8_t c_hash[32];
            static polyr z[RACCOONG_ELL];
            static int16_t h[RACCOONG_K][RACCOONG_N];
            shake256_squeeze(&rng, random, 32);
            stretch = 2000 + random[0];
            sign(sig, sk, msg, 32, random, cases);
            must(raccoong_deserialize_signature(c_hash, z, h, sig, SIG), "bad signature", cases);
            norm = 0;
            for (int i = 0; i < 9 * 256; i++) {
                double x = center_q(z[i / 256].coeffs[i % 256]);
                double y = ldexp(h[i / 256][i % 256], RACCOONG_NU_W);
                norm += x * x + y * y;
            }
            norm = sqrt(norm) / raccoong_b2_bound();
        } while (want ? norm > 1 || norm < 0.999 : norm <= 1 || norm > 1.001);
        must(thrc_verify(pk, PK, msg, 32, sig, SIG) == want, "other verdict than expected", cases);
        fprintf(stderr, "norm / bound = %f\n", norm);
        printf("\ncount = %d\nvalid = %d\n", cases + 1 - want, want);
        hex("seed", seed, 32);
        hex("msg", msg, 32);
        hex("whole_sig", sig, SIG);
    }
    return 0;
}
