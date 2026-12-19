/* Makes X25519MLKEM768 records for vectors/hybrid.txt with OpenSSL 3.5 or
 * later. See tools/hybrid.py, which runs it.
 *
 * In each, OpenSSL's ML-KEM and X25519 make the server's share from known
 * random bytes, and OpenSSL's own X25519MLKEM768 has to find the same secret
 * from the client's key. A second record has a server share that OpenSSL's
 * X25519MLKEM768 made by itself. */

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

static void hex(const char *name, const unsigned char *p, size_t n)
{
	printf("%s = ", name);
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
}

/* Bytes that depend on the record and the name. */
static void some(const char *name, int k, unsigned char *out, size_t n)
{
	char label[64];
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	snprintf(label, sizeof label, "hybrid %s %d", name, k);
	CHECK(EVP_DigestInit_ex(c, EVP_shake256(), NULL));
	CHECK(EVP_DigestUpdate(c, label, strlen(label)));
	CHECK(EVP_DigestFinalXOF(c, out, n));
	EVP_MD_CTX_free(c);
}

static EVP_PKEY *from_bytes(const char *alg, const char *what, unsigned char *p, size_t n, int kind)
{
	EVP_PKEY *key = NULL;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	OSSL_PARAM params[] = { OSSL_PARAM_octet_string(what, p, n), OSSL_PARAM_END };
	CHECK(c && EVP_PKEY_fromdata_init(c) > 0);
	CHECK(EVP_PKEY_fromdata(c, &key, kind, params) > 0);
	EVP_PKEY_CTX_free(c);
	return key;
}

static size_t get(EVP_PKEY *key, const char *what, unsigned char *out, size_t max)
{
	size_t n = 0;
	CHECK(EVP_PKEY_get_octet_string_param(key, what, out, max, &n));
	return n;
}

static void decaps(EVP_PKEY *key, const unsigned char *ct, size_t n, unsigned char *ss)
{
	size_t len = 64;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
	CHECK(EVP_PKEY_decapsulate_init(c, NULL) > 0);
	CHECK(EVP_PKEY_decapsulate(c, ss, &len, ct, n) > 0 && len == 64);
	EVP_PKEY_CTX_free(c);
}

int main(void)
{
	for (int k = 0; k < 3; k++) {
		unsigned char seed[64], x[32], rand[64], priv[2432], client[1216], server[1120], secret[64], again[64];
		size_t n;
		some("seed", k, seed, 64);
		some("client x25519", k, x, 32);
		some("server", k, rand, 64);

		/* The client's key, and the same one as OpenSSL's hybrid key. */
		EVP_PKEY *kem = from_bytes("ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64, EVP_PKEY_KEYPAIR);
		CHECK(get(kem, OSSL_PKEY_PARAM_PRIV_KEY, priv, 2400) == 2400);
		memcpy(priv + 2400, x, 32);
		EVP_PKEY *both = from_bytes("X25519MLKEM768", OSSL_PKEY_PARAM_PRIV_KEY, priv, 2432, EVP_PKEY_KEYPAIR);
		CHECK(get(both, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, client, 1216) == 1216);

		/* The server's share, from its random bytes. */
		size_t ct_len = 1088, ss_len = 32;
		EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
		OSSL_PARAM params[] = { OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, rand, 32), OSSL_PARAM_END };
		CHECK(EVP_PKEY_encapsulate_init(c, params) > 0);
		CHECK(EVP_PKEY_encapsulate(c, server, &ct_len, secret, &ss_len) > 0 && ct_len == 1088 && ss_len == 32);
		EVP_PKEY_CTX_free(c);
		EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, rand + 32, 32);
		EVP_PKEY *theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, client + 1184, 32);
		n = 32;
		CHECK(EVP_PKEY_get_raw_public_key(mine, server + 1088, &n) && n == 32);
		c = EVP_PKEY_CTX_new(mine, NULL);
		CHECK(EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, theirs) > 0);
		CHECK(EVP_PKEY_derive(c, secret + 32, &n) > 0 && n == 32);
		EVP_PKEY_CTX_free(c);
		decaps(both, server, sizeof server, again);
		CHECK(memcmp(secret, again, 64) == 0);

		for (int own = 0; own < 2; own++) {
			if (own) {
				size_t a = sizeof server, b = sizeof secret;
				c = EVP_PKEY_CTX_new_from_pkey(NULL, both, NULL);
				CHECK(EVP_PKEY_encapsulate_init(c, NULL) > 0);
				CHECK(EVP_PKEY_encapsulate(c, server, &a, secret, &b) > 0 && a == 1120 && b == 64);
				EVP_PKEY_CTX_free(c);
			}
			printf("op = exchange\nset = X25519MLKEM768\n");
			hex("d", seed, 32);
			hex("z", seed + 32, 32);
			hex("x_secret", x, 32);
			if (!own)
				hex("rand", rand, 64);
			hex("client", client, sizeof client);
			hex("server", server, sizeof server);
			hex("secret", secret, sizeof secret);
			printf("\n");
		}
		EVP_PKEY_free(kem);
		EVP_PKEY_free(both);
		EVP_PKEY_free(mine);
		EVP_PKEY_free(theirs);
	}
	return 0;
}
