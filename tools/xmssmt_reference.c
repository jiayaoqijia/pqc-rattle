/*
 * Makes one XMSS^MT test vector with the reference implementation.
 *
 * usage: xmssmt_reference <oid>
 *
 * Build it inside a checkout of https://github.com/XMSS/xmss-reference
 * (commit 171ccbd):
 *
 *   gcc -O3 -I. -o xmssmt_reference xmssmt_reference.c params.c hash.c \
 *       fips202.c hash_address.c randombytes.c wots.c xmss_core.c utils.c \
 *       -lcrypto
 *   for oid in $(seq 56); do ./xmssmt_reference $oid; done
 *
 * Subtrees of height 20 would take hours, so there the nodes next to the path
 * are made up. A verifier can't tell: the root follows from them and the leaf.
 * Such a signature tests only verification, and its seed leads to another key.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "utils.h"
#include "wots.h"
#include "xmss_core.h"
// For its static function compute_root.
#include "xmss_commons.c"

static void hex(const char *name, const unsigned char *v, unsigned long long len)
{
    printf("%s = ", name);
    for (unsigned long long i = 0; i < len; i++) {
        printf("%02x", v[i]);
    }
    printf("\n");
}

// Signs with made-up nodes next to the path, and sets the root in pk.
static void sign_one_path(const xmss_params *p, unsigned char *pk, const unsigned char *seed,
                          unsigned long long index, unsigned char *sm,
                          const unsigned char *msg, unsigned long long len)
{
    const unsigned char *pub_seed = seed + 2 * p->n;
    unsigned int layer_bytes = p->wots_sig_bytes + p->tree_height * p->n;
    unsigned char *layers = sm + p->index_bytes + p->n;
    unsigned char roots[12][64], digest[64], index32[32];
    for (int signing = 0; signing < 2; signing++) {
        unsigned long long tree = index;
        for (unsigned int i = 0; i < p->d; i++) {
            uint32_t leaf_index = tree & ((1U << p->tree_height) - 1);
            tree >>= p->tree_height;
            uint32_t ots[8] = {0}, ltree[8] = {0}, node[8] = {0};
            uint32_t *all[3] = {ots, ltree, node};
            for (int t = 0; t < 3; t++) {
                set_layer_addr(all[t], i);
                set_tree_addr(all[t], tree);
                set_type(all[t], t);
            }
            set_ots_addr(ots, leaf_index);
            set_ltree_addr(ltree, leaf_index);
            unsigned char *sig = layers + i * layer_bytes;
            unsigned char *path = sig + p->wots_sig_bytes;
            if (signing) {
                wots_sign(p, sig, i ? roots[i - 1] : digest, seed, pub_seed, ots);
                continue;
            }
            for (unsigned int k = 0; k < p->tree_height * p->n; k++) {
                path[k] = (unsigned char)((k * k + 31 * k + 101 * i + p->n) >> 3);
            }
            unsigned char leaf[64];
            gen_leaf_wots(p, leaf, seed, pub_seed, ltree, ots);
            compute_root(p, roots[i], leaf, leaf_index, path, pub_seed, node);
        }
        if (signing) {
            break;
        }
        memcpy(pk, roots[p->d - 1], p->n);
        memcpy(pk + p->n, pub_seed, p->n);
        ull_to_bytes(sm, p->index_bytes, index);
        ull_to_bytes(index32, 32, index);
        prf(p, sm + p->index_bytes, index32, seed + p->n);
        unsigned int prefix = p->padding_len + 3 * p->n;
        unsigned char *buf = malloc(prefix + len);
        memcpy(buf + prefix, msg, len);
        hash_message(p, digest, sm + p->index_bytes, pk, index, buf, len);
        free(buf);
    }
    memcpy(sm + p->sig_bytes, msg, len);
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
    if (p.tree_height == 20) {
        sign_one_path(&p, pk + 4, seed, index, sm, msg, sizeof msg);
    } else {
        xmssmt_core_seed_keypair(&p, pk + 4, sk, seed);
        ull_to_bytes(sk, p.index_bytes, index);
        xmssmt_core_sign(&p, sk, sm, &smlen, msg, sizeof msg);
    }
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
