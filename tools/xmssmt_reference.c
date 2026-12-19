/*
 * Makes one XMSS^MT test vector with the reference implementation.
 *
 * usage: xmssmt_reference <oid>
 *
 * Build it inside a checkout of https://github.com/XMSS/xmss-reference
 * (commit 171ccbd):
 *
 *   gcc -O3 -I. -o xmssmt_reference xmssmt_reference.c params.c hash.c \
 *       fips202.c hash_address.c randombytes.c wots.c xmss_core.c \
 *       xmss_commons.c utils.c -lcrypto
 *   for oid in $(seq 56); do ./xmssmt_reference $oid; done
 *
 * Subtrees of height 20 take from a quarter of an hour to several hours each.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "utils.h"
#include "xmss_core.h"

static void hex(const char *name, const unsigned char *v, unsigned long long len)
{
    printf("%s = ", name);
    for (unsigned long long i = 0; i < len; i++) {
        printf("%02x", v[i]);
    }
    printf("\n");
}

int main(int argc, char **argv)
{
    xmss_params p;
    uint32_t oid = argc == 2 ? (uint32_t)atoi(argv[1]) : 0;
    if (xmssmt_parse_oid(&p, oid)) {
        fprintf(stderr, "usage: xmssmt_reference <oid, from 1 to 56>\n");
        return 2;
    }
    unsigned char seed[3 * 64], pk[4 + 2 * 64], sk[16 + 4 * 64];
    for (unsigned int i = 0; i < 3 * p.n; i++) {
        seed[i] = (unsigned char)(i * 7 + oid * 29 + 3);
    }
    ull_to_bytes(pk, 4, oid);

    // An index that takes another leaf in every layer.
    unsigned long long index = 0x9a7b3c5d1e2f468ULL & ((1ULL << p.full_height) - 1);
    unsigned char msg[40];
    for (unsigned int i = 0; i < sizeof msg; i++) {
        msg[i] = (unsigned char)(i * 11 + oid);
    }
    unsigned char *sm = malloc(p.sig_bytes + sizeof msg);
    unsigned char *out = malloc(p.sig_bytes + sizeof msg);
    unsigned long long smlen = p.sig_bytes + sizeof msg, outlen;
    xmssmt_core_seed_keypair(&p, pk + 4, sk, seed);
    ull_to_bytes(sk, p.index_bytes, index);
    xmssmt_core_sign(&p, sk, sm, &smlen, msg, sizeof msg);
    if (xmssmt_core_sign_open(&p, out, &outlen, sm, smlen, pk + 4)
        || outlen != sizeof msg) {
        fprintf(stderr, "the reference refused its own signature\n");
        return 1;
    }
    printf("op = mt\noid = %u\nindex = %llu\n", oid, index);
    hex("seed", seed, 3 * p.n);
    hex("msg", msg, sizeof msg);
    hex("pk", pk, 4 + 2 * p.n);
    hex("sig", sm, p.sig_bytes);
    printf("\n");
    return 0;
}
