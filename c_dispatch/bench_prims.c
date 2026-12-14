/* c_dispatch/bench_prims.c
 * ═══════════════════════════════════════════════════════════════════
 * Isolated Sub-Primitive Microsecond Profiler (p50)
 *
 * Measures each individual cryptographic sub-operation across all
 * active hybrid key-exchange groups for Gantt/timeline visualization:
 *   - ec_keygen_us, kem_keygen_us, pool_pop_us
 *   - ec_derive_us, kem_encaps_us, kem_decaps_us, hkdf_us
 *
 * Usage:
 *   ./bench_prims [--runs 200] [--json primitives.json]
 * ═══════════════════════════════════════════════════════════════════
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>

#include "include/algo_config.h"
#include "include/crypto_engine.h"
#include "include/key_pool.h"

static inline double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static double median_us(double *samples, int n)
{
    if (n <= 0) return 0.0;
    qsort(samples, (size_t)n, sizeof(double), cmp_double);
    return samples[(int)((n - 1) * 0.50)];
}

typedef struct {
    const char *label;
    double ec_keygen_us;
    double kem_keygen_us;
    double pool_pop_us;
    double ec_derive_us;
    double kem_encaps_us;
    double kem_decaps_us;
    double hkdf_us;
} PrimStats;

static int profile_combo(const AlgoCombo *combo, int runs, PrimStats *out)
{
    memset(out, 0, sizeof(*out));
    out->label = combo->label;

    OQS_KEM *kem = OQS_KEM_new(combo->pqc_name);
    if (!kem) return -1;

    uint8_t *kem_pk = malloc(kem->length_public_key);
    uint8_t *kem_sk = malloc(kem->length_secret_key);
    uint8_t *kem_ct = malloc(kem->length_ciphertext);
    uint8_t *kem_ss1 = malloc(kem->length_shared_secret);
    uint8_t *kem_ss2 = malloc(kem->length_shared_secret);
    double *samples = malloc(sizeof(double) * (size_t)runs);

    if (!kem_pk || !kem_sk || !kem_ct || !kem_ss1 || !kem_ss2 || !samples) {
        free(kem_pk); free(kem_sk); free(kem_ct); free(kem_ss1); free(kem_ss2);
        free(samples); OQS_KEM_free(kem);
        return -1;
    }

    /* 1. Classical EC KeyGen + Wire Export */
    for (int i = -2; i < runs; i++) {
        uint8_t pub[300];
        size_t pub_len = 0;
        double t0 = now_us();
        EVP_PKEY *k = crypto_generate_keypair(combo->classical_curve);
        if (k) {
            if (combo->classical_curve == CURVE_X25519)
                crypto_export_x25519_pub_raw(k, pub, &pub_len);
            else
                crypto_export_ec_pub_der(k, pub, &pub_len);
            EVP_PKEY_free(k);
        }
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->ec_keygen_us = median_us(samples, runs);

    /* 2. PQC KEM KeyGen */
    for (int i = -2; i < runs; i++) {
        double t0 = now_us();
        OQS_KEM_keypair(kem, kem_pk, kem_sk);
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->kem_keygen_us = median_us(samples, runs);

    /* 3. Dual Key Pool O(1) Pop */
    const AlgoCombo *arr[1] = { combo };
    if (key_pool_init(arr, 1, (size_t)(runs + 8)) == 0) {
        for (int i = -2; i < runs; i++) {
            ClientKeyShare ks;
            int hit = 0;
            double t0 = now_us();
            key_pool_pop(combo, &ks, &hit);
            double t1 = now_us();
            client_key_share_free(&ks);
            if (i >= 0) samples[i] = t1 - t0;
        }
        out->pool_pop_us = median_us(samples, runs);
        key_pool_destroy();
    }

    /* 4. Classical ECDH Peer Load + Secret Derivation */
    EVP_PKEY *cli_ec = crypto_generate_keypair(combo->classical_curve);
    EVP_PKEY *srv_ec = crypto_generate_keypair(combo->classical_curve);
    uint8_t srv_pub[300];
    size_t srv_pub_len = 0;
    if (combo->classical_curve == CURVE_X25519)
        crypto_export_x25519_pub_raw(srv_ec, srv_pub, &srv_pub_len);
    else
        crypto_export_ec_pub_der(srv_ec, srv_pub, &srv_pub_len);

    uint8_t ecdh_ss[48];
    size_t ecdh_len = sizeof(ecdh_ss);
    for (int i = -2; i < runs; i++) {
        ecdh_len = sizeof(ecdh_ss);
        double t0 = now_us();
        EVP_PKEY *peer = (combo->classical_curve == CURVE_X25519)
            ? crypto_load_x25519_pub_raw(srv_pub, srv_pub_len)
            : crypto_load_ec_pub_der(srv_pub, srv_pub_len);
        if (peer) {
            crypto_derive_ecdh_secret(cli_ec, peer, ecdh_ss, &ecdh_len);
            EVP_PKEY_free(peer);
        }
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->ec_derive_us = median_us(samples, runs);
    EVP_PKEY_free(cli_ec);
    EVP_PKEY_free(srv_ec);

    /* 5. PQC KEM Encaps (Server) */
    for (int i = -2; i < runs; i++) {
        double t0 = now_us();
        OQS_KEM_encaps(kem, kem_ct, kem_ss1, kem_pk);
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->kem_encaps_us = median_us(samples, runs);

    /* 6. PQC KEM Decaps (Client) */
    for (int i = -2; i < runs; i++) {
        double t0 = now_us();
        OQS_KEM_decaps(kem, kem_ss2, kem_ct, kem_sk);
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->kem_decaps_us = median_us(samples, runs);

    /* 7. HKDF-SHA256 Combiner */
    uint8_t session_key[32];
    for (int i = -2; i < runs; i++) {
        double t0 = now_us();
        hybrid_derive_session_key(combo, "sha256", ecdh_ss, ecdh_len,
                                  kem_ss2, kem->length_shared_secret, session_key);
        double t1 = now_us();
        if (i >= 0) samples[i] = t1 - t0;
    }
    out->hkdf_us = median_us(samples, runs);

    free(kem_pk); free(kem_sk); free(kem_ct); free(kem_ss1); free(kem_ss2);
    free(samples);
    OQS_KEM_free(kem);
    return 0;
}

int main(int argc, char *argv[])
{
    int runs = 200;
    const char *json_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc)
            runs = atoi(argv[++i]);
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc)
            json_path = argv[++i];
    }
    if (runs < 10) runs = 10;

    PrimStats all[NUM_ALGO_COMBOS];
    int count = 0;

    printf("\n═══════════════════════════════════════════════════════════════════════════════════════════\n");
    printf("  Sub-Primitive Microsecond Profiler (p50 over %d iterations)\n", runs);
    printf("═══════════════════════════════════════════════════════════════════════════════════════════\n");
    printf("  %-32s | %8s | %8s | %7s | %8s | %8s | %8s | %6s\n",
           "Key-Exchange Group", "EC_KG", "KEM_KG", "PoolPop", "EC_Der", "KEM_Enc", "KEM_Dec", "HKDF");
    printf("  -----------------------------------------------------------------------------------------\n");

    for (int i = 0; i < NUM_ALGO_COMBOS; i++) {
        if (ALGORITHM_COMBOS[i].profile != PROFILE_HYBRID) continue;
        if (profile_combo(&ALGORITHM_COMBOS[i], runs, &all[count]) == 0) {
            PrimStats *p = &all[count];
            printf("  %-32s | %6.1fµs | %6.1fµs | %5.1fµs | %6.1fµs | %6.1fµs | %6.1fµs | %4.1fµs\n",
                   p->label, p->ec_keygen_us, p->kem_keygen_us, p->pool_pop_us,
                   p->ec_derive_us, p->kem_encaps_us, p->kem_decaps_us, p->hkdf_us);
            count++;
        }
    }
    printf("═══════════════════════════════════════════════════════════════════════════════════════════\n\n");

    if (json_path) {
        FILE *fp = fopen(json_path, "w");
        if (!fp) {
            perror("fopen");
            return 1;
        }
        fprintf(fp, "[\n");
        for (int i = 0; i < count; i++) {
            PrimStats *p = &all[i];
            fprintf(fp, "  {\n");
            fprintf(fp, "    \"cipher_suite\": \"%s\",\n", p->label);
            fprintf(fp, "    \"ec_keygen_us\": %.3f,\n", p->ec_keygen_us);
            fprintf(fp, "    \"kem_keygen_us\": %.3f,\n", p->kem_keygen_us);
            fprintf(fp, "    \"pool_pop_us\": %.3f,\n", p->pool_pop_us);
            fprintf(fp, "    \"ec_derive_us\": %.3f,\n", p->ec_derive_us);
            fprintf(fp, "    \"kem_encaps_us\": %.3f,\n", p->kem_encaps_us);
            fprintf(fp, "    \"kem_decaps_us\": %.3f,\n", p->kem_decaps_us);
            fprintf(fp, "    \"hkdf_us\": %.3f\n", p->hkdf_us);
            fprintf(fp, "  }%s\n", (i < count - 1) ? "," : "");
        }
        fprintf(fp, "]\n");
        fclose(fp);
        printf("[✔] Exported primitive breakdown -> %s\n\n", json_path);
    }

    return 0;
}
