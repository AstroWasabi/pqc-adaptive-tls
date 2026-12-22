/* c_dispatch/bench_interleaved.c
 * ═══════════════════════════════════════════════════════════════════
 * Interleaved A/B/C... Ablation Benchmark for Hybrid PQC Key Exchange
 *
 * Motivation
 * ----------
 * bench_e2e runs every configuration in its own contiguous block
 * (all baseline handshakes, then all pooled handshakes, ...). Any slow
 * drift in the network or host (Wi-Fi contention, thermal state, other
 * tenants) is then perfectly confounded with the configuration under
 * test. This tool removes that confound:
 *
 *   * Every "arm" (configuration) is executed once per ROUND, and the
 *     execution order inside a round is re-randomised every round, so
 *     all arms sample the same time window and order effects average out.
 *   * An optional `null` arm is bit-for-bit identical to `base`. The
 *     difference between `base` and `null` is the empirical noise floor
 *     of the testbed: no real effect smaller than that can be claimed.
 *   * Client pool, parallel routing and server pool are independent
 *     factors, so pool and parallelism contributions can be separated
 *     (full ablation), and the server contribution can be isolated.
 *
 * Server-side pool toggle (no server changes required)
 * ----------------------------------------------------
 * The server pool is a process-level flag of ./server. To toggle it per
 * handshake without touching the server, run TWO unmodified server
 * processes and let the client alternate between their ports:
 *     ./server                          --port 4444   (inline keygen)
 *     ./server --precompute --capacity N --port 4445  (pooled)
 * Arms with server_pool=1 connect to --port-pooled, others connect to
 * --port-inline. See experiments/start_dual_servers.sh.
 *
 * Output: one raw per-handshake CSV per invocation ("batch"). Batches
 * are the unit of statistical replication; analyse with
 * analysis/analyze_interleaved.py.
 * ═══════════════════════════════════════════════════════════════════
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "include/algo_config.h"
#include "include/dispatcher.h"
#include "include/engine.h"
#include "include/key_pool.h"
#include "include/telemetry.h"

extern int g_client_use_key_pool;
extern int g_server_port;

/* Must match the layout used in client.c */
typedef struct {
    double ch_prep_ms;
    double post_sh_ms;
    double total_ms;
    int    pool_hit;
    int    ok;
} HandshakeTiming;

int execute_dispatch_handshake_v2(const char *host,
                                  const AlgoCombo *combo,
                                  const char *kdf_type,
                                  DispatchRoute local_route,
                                  HandshakeTiming *out_timing);

/* ─── Arm definitions ─────────────────────────────────────────────── */

typedef enum { M_SEQ, M_PAR, M_ADA } ArmMode;

typedef struct {
    const char *name;
    ArmMode     mode;
    int         client_pool;
    int         server_pool;
    const char *desc;
} ArmDef;

static const ArmDef ARM_TABLE[] = {
    { "base",     M_SEQ, 0, 0, "Sequential, inline keygen, inline server (standard baseline)" },
    { "null",     M_SEQ, 0, 0, "IDENTICAL to base: empirical noise-floor control" },
    { "par",      M_PAR, 0, 0, "Parallel Phase B, no pools" },
    { "seqpool",  M_SEQ, 1, 0, "Sequential + client pool, inline server" },
    { "parpool",  M_PAR, 1, 0, "Parallel + client pool, inline server" },
    { "adapool",  M_ADA, 1, 0, "Adaptive + client pool, inline server" },
    { "srvpool",  M_SEQ, 0, 1, "Sequential, inline client keygen, SERVER pool only" },
    { "full_par", M_PAR, 1, 1, "Parallel + client pool + server pool (proposed, strict parallel)" },
    { "full_ada", M_ADA, 1, 1, "Adaptive + client pool + server pool (proposed, adaptive)" },
};
#define N_ARM_TABLE ((int)(sizeof(ARM_TABLE) / sizeof(ARM_TABLE[0])))
#define MAX_ARMS 16

static const char *DEFAULT_ARMS = "base,null,par,seqpool,parpool,srvpool,full_par,full_ada";

/* ─── Options ─────────────────────────────────────────────────────── */

static const char *g_host         = "127.0.0.1";
static int         g_port_inline  = 4444;
static int         g_port_pooled  = 0;      /* 0 = unset */
static int         g_rounds       = 200;
static int         g_warmup       = 5;
static int         g_batch_id     = 1;
static uint64_t    g_seed         = 0;
static size_t      g_capacity     = 0;      /* 0 = auto */
static const char *g_kdf          = "sha256";
static const char *g_arms_csv     = NULL;
static const char *g_combo_filter = NULL;
static const char *g_raw_csv      = "interleaved_raw.csv";
static const char *g_host_profile = "host_profile.json";

static const ArmDef *g_arms[MAX_ARMS];
static int           g_n_arms = 0;

/* ─── RNG (xorshift64*, deterministic from --seed) ───────────────── */

static uint64_t g_rng_state = 88172645463325252ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 2685821657736338717ULL;
}

static void shuffle_ints(int *a, int n)
{
    for (int i = n - 1; i > 0; i--) {
        int j = (int)(rng_next() % (uint64_t)(i + 1));
        int t = a[i]; a[i] = a[j]; a[j] = t;
    }
}

/* ─── Helpers ─────────────────────────────────────────────────────── */

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static double median_of(const double *v, int n)
{
    if (n <= 0) return 0.0;
    double *tmp = malloc(sizeof(double) * (size_t)n);
    if (!tmp) return 0.0;
    memcpy(tmp, v, sizeof(double) * (size_t)n);
    qsort(tmp, (size_t)n, sizeof(double), cmp_double);
    double m = (n % 2) ? tmp[n / 2] : 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]);
    free(tmp);
    return m;
}

static const ArmDef *find_arm(const char *name)
{
    for (int i = 0; i < N_ARM_TABLE; i++)
        if (strcmp(ARM_TABLE[i].name, name) == 0) return &ARM_TABLE[i];
    return NULL;
}

static void print_arms(void)
{
    printf("Available arms:\n");
    for (int i = 0; i < N_ARM_TABLE; i++) {
        printf("  %-9s mode=%-3s client_pool=%d server_pool=%d  %s\n",
               ARM_TABLE[i].name,
               ARM_TABLE[i].mode == M_SEQ ? "SEQ" : (ARM_TABLE[i].mode == M_PAR ? "PAR" : "ADA"),
               ARM_TABLE[i].client_pool, ARM_TABLE[i].server_pool, ARM_TABLE[i].desc);
    }
    printf("Default: %s\n", DEFAULT_ARMS);
}

static void print_usage(const char *prog)
{
    printf("Usage: %s --host <IP> [OPTIONS]\n\n", prog);
    printf("  --host <IP>            Server IP (default 127.0.0.1)\n");
    printf("  --port-inline <P>      Port of the server WITHOUT --precompute (default 4444)\n");
    printf("  --port-pooled <P>      Port of the server WITH --precompute (required if any\n");
    printf("                         selected arm uses the server pool)\n");
    printf("  --rounds <N>           Rounds per batch; each round runs every arm once (default 200)\n");
    printf("  --warmup <W>           Untimed warmup handshakes per arm per suite (default 5)\n");
    printf("  --arms <a,b,...>       Arms to interleave (default %s)\n", DEFAULT_ARMS);
    printf("  --list-arms            Describe all arms and exit\n");
    printf("  --combo <substr>       Only run suites whose label contains <substr>\n");
    printf("  --batch <ID>           Batch id written to the CSV (default 1)\n");
    printf("  --seed <S>             RNG seed for per-round arm order (default: time-based)\n");
    printf("  --capacity <C>         Client pool slots per suite (default: auto-sized)\n");
    printf("  --kdf <sha256|blake3>  KDF combiner (default sha256)\n");
    printf("  --raw-csv <FILE>       Raw per-handshake CSV (default interleaved_raw.csv)\n");
    printf("  --host-profile <FILE>  Host telemetry JSON path (default host_profile.json)\n");
    printf("  -h, --help             This help\n");
}

static void parse_args(int argc, char *argv[])
{
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--host") && i + 1 < argc)            g_host = argv[++i];
        else if (!strcmp(argv[i], "--port-inline") && i + 1 < argc) g_port_inline = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--port-pooled") && i + 1 < argc) g_port_pooled = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--rounds") && i + 1 < argc)      g_rounds = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc)      g_warmup = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--arms") && i + 1 < argc)        g_arms_csv = argv[++i];
        else if (!strcmp(argv[i], "--combo") && i + 1 < argc)       g_combo_filter = argv[++i];
        else if (!strcmp(argv[i], "--batch") && i + 1 < argc)       g_batch_id = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc)        g_seed = (uint64_t)strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--capacity") && i + 1 < argc)    g_capacity = (size_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--kdf") && i + 1 < argc)         g_kdf = argv[++i];
        else if (!strcmp(argv[i], "--raw-csv") && i + 1 < argc)     g_raw_csv = argv[++i];
        else if (!strcmp(argv[i], "--host-profile") && i + 1 < argc) g_host_profile = argv[++i];
        else if (!strcmp(argv[i], "--list-arms")) { print_arms(); exit(0); }
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { print_usage(argv[0]); exit(0); }
        else { fprintf(stderr, "[!] Unknown or incomplete option: %s\n", argv[i]); print_usage(argv[0]); exit(2); }
    }
    if (g_rounds < 1) g_rounds = 1;
    if (g_warmup < 0) g_warmup = 0;
}

static int build_arm_list(void)
{
    char *dup = strdup(g_arms_csv ? g_arms_csv : DEFAULT_ARMS);
    if (!dup) return -1;
    char *save = NULL;
    for (char *tok = strtok_r(dup, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        const ArmDef *a = find_arm(tok);
        if (!a) { fprintf(stderr, "[!] Unknown arm '%s' (see --list-arms)\n", tok); free(dup); return -1; }
        for (int k = 0; k < g_n_arms; k++)
            if (g_arms[k] == a) { fprintf(stderr, "[!] Duplicate arm '%s'\n", tok); free(dup); return -1; }
        if (g_n_arms >= MAX_ARMS) { fprintf(stderr, "[!] Too many arms\n"); free(dup); return -1; }
        g_arms[g_n_arms++] = a;
    }
    free(dup);
    return g_n_arms > 0 ? 0 : -1;
}

static DispatchRoute arm_route(const ArmDef *a, const AlgoCombo *combo)
{
    switch (a->mode) {
        case M_PAR: return ROUTE_PARALLEL;
        case M_ADA: return adaptive_dispatch(combo);
        default:    return ROUTE_SEQUENTIAL;
    }
}

/* Run one handshake for an arm. Returns 0 on success. */
static int run_arm_once(const ArmDef *a, const AlgoCombo *combo,
                        HandshakeTiming *t, DispatchRoute *route_out, int *port_out)
{
    DispatchRoute route = arm_route(a, combo);
    int port = a->server_pool ? g_port_pooled : g_port_inline;

    g_client_use_key_pool = a->client_pool;
    g_server_port = port;

    if (route_out) *route_out = route;
    if (port_out)  *port_out = port;

    memset(t, 0, sizeof(*t));
    return (execute_dispatch_handshake_v2(g_host, combo, g_kdf, route, t) == 0 && t->ok) ? 0 : -1;
}

int main(int argc, char *argv[])
{
    parse_args(argc, argv);

    if (build_arm_list() != 0) return 2;

    int need_client_pool = 0, need_server_pool = 0, n_client_pool_arms = 0, has_base = 0;
    for (int i = 0; i < g_n_arms; i++) {
        if (g_arms[i]->client_pool) { need_client_pool = 1; n_client_pool_arms++; }
        if (g_arms[i]->server_pool) need_server_pool = 1;
        if (strcmp(g_arms[i]->name, "base") == 0) has_base = 1;
    }
    if (need_server_pool && g_port_pooled <= 0) {
        fprintf(stderr, "[!] Selected arms use the server pool; --port-pooled <P> is required.\n"
                        "    Start: ./server --precompute --capacity N --port <P>\n");
        return 2;
    }
    if (need_server_pool && g_port_pooled == g_port_inline) {
        fprintf(stderr, "[!] --port-pooled must differ from --port-inline.\n");
        return 2;
    }

    if (g_seed == 0) g_seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    g_rng_state = g_seed ? g_seed : 88172645463325252ULL;
    for (int i = 0; i < 8; i++) (void)rng_next(); /* decorrelate small seeds */

    host_profile_init();
    host_profile_export_json(g_host_profile);
    const HostProfile *hp = get_host_profile();
    engine_init();

    const AlgoCombo *hybrids[NUM_ALGO_COMBOS];
    int n_hybrids = 0;
    for (int i = 0; i < NUM_ALGO_COMBOS; i++) {
        if (ALGORITHM_COMBOS[i].profile != PROFILE_HYBRID) continue;
        if (g_combo_filter && !strstr(ALGORITHM_COMBOS[i].label, g_combo_filter)) continue;
        hybrids[n_hybrids++] = &ALGORITHM_COMBOS[i];
    }
    if (n_hybrids == 0) {
        fprintf(stderr, "[!] No hybrid suite matches --combo '%s'\n", g_combo_filter ? g_combo_filter : "");
        engine_shutdown();
        return 2;
    }

    size_t needed_cap = (size_t)n_client_pool_arms * (size_t)(g_rounds + g_warmup) + 32;
    size_t eff_cap = g_capacity ? g_capacity : needed_cap;
    if (need_client_pool && eff_cap < needed_cap) {
        fprintf(stderr, "[!] WARNING: --capacity %zu < needed %zu; pool misses/refills will contaminate results.\n",
                eff_cap, needed_cap);
    }

    printf("\n═══════════════════════════════════════════════════════════════\n");
    printf("  Interleaved Ablation Benchmark (batch %d)\n", g_batch_id);
    printf("═══════════════════════════════════════════════════════════════\n");
    printf("  Client Host : %s (%s, %d logical / %d physical cores)\n",
           hp->hostname, hp->is_virtualized ? hp->sys_vendor : "Bare Metal",
           hp->logical_cores, hp->physical_cores);
    printf("  Server      : %s  inline-port=%d  pooled-port=%d\n",
           g_host, g_port_inline, g_port_pooled);
    printf("  Rounds      : %d (+%d warmup/arm/suite), seed=%llu\n",
           g_rounds, g_warmup, (unsigned long long)g_seed);
    printf("  Arms (%d)   : ", g_n_arms);
    for (int i = 0; i < g_n_arms; i++) printf("%s%s", g_arms[i]->name, i + 1 < g_n_arms ? ", " : "\n");
    if (need_client_pool) printf("  Client pool : %zu slots/suite\n", eff_cap);
    if (!has_base) printf("  [note] no 'base' arm selected: deltas will not be printed.\n");
    printf("═══════════════════════════════════════════════════════════════\n\n");

    if (need_client_pool) {
        if (key_pool_init(hybrids, n_hybrids, eff_cap) != 0) {
            fprintf(stderr, "[!] Failed to initialise client key pool.\n");
            engine_shutdown();
            return 1;
        }
    }

    FILE *csv = fopen(g_raw_csv, "w");
    if (!csv) { perror("fopen raw csv"); if (need_client_pool) key_pool_destroy(); engine_shutdown(); return 1; }
    fprintf(csv, "batch,combo,arm,round,pos,route,port,t_start_ms,ch_prep_ms,post_sh_ms,wire_ms,total_ms,pool_hit,ok\n");

    double t0 = now_ms();

    double *crypto_s[MAX_ARMS], *total_s[MAX_ARMS];
    int     n_valid[MAX_ARMS], n_hit[MAX_ARMS], n_fail[MAX_ARMS];
    for (int i = 0; i < MAX_ARMS; i++) { crypto_s[i] = total_s[i] = NULL; }
    for (int i = 0; i < g_n_arms; i++) {
        crypto_s[i] = malloc(sizeof(double) * (size_t)g_rounds);
        total_s[i]  = malloc(sizeof(double) * (size_t)g_rounds);
        if (!crypto_s[i] || !total_s[i]) { fprintf(stderr, "[!] OOM\n"); return 1; }
    }

    int order[MAX_ARMS];

    for (int ci = 0; ci < n_hybrids; ci++) {
        const AlgoCombo *combo = hybrids[ci];
        printf("───────────────────────────────────────────────────────────────\n");
        printf("  Suite: %s\n", combo->label);
        printf("───────────────────────────────────────────────────────────────\n");

        /* Untimed warmups (fixed arm order; they also warm server pools and TCP paths) */
        for (int ai = 0; ai < g_n_arms; ai++) {
            for (int w = 0; w < g_warmup; w++) {
                HandshakeTiming wt;
                (void)run_arm_once(g_arms[ai], combo, &wt, NULL, NULL);
            }
        }

        for (int i = 0; i < g_n_arms; i++) { n_valid[i] = n_hit[i] = n_fail[i] = 0; }

        for (int r = 0; r < g_rounds; r++) {
            for (int i = 0; i < g_n_arms; i++) order[i] = i;
            shuffle_ints(order, g_n_arms);

            for (int pos = 0; pos < g_n_arms; pos++) {
                int ai = order[pos];
                const ArmDef *a = g_arms[ai];
                HandshakeTiming t;
                DispatchRoute route = ROUTE_SEQUENTIAL;
                int port = 0;
                double t_start = now_ms() - t0;
                int rc = run_arm_once(a, combo, &t, &route, &port);

                double wire = 0.0;
                if (rc == 0) {
                    wire = t.total_ms - (t.ch_prep_ms + t.post_sh_ms);
                    if (wire < 0.0) wire = 0.0;
                    crypto_s[ai][n_valid[ai]] = t.ch_prep_ms + t.post_sh_ms;
                    total_s[ai][n_valid[ai]]  = t.total_ms;
                    n_valid[ai]++;
                    if (t.pool_hit) n_hit[ai]++;
                } else {
                    n_fail[ai]++;
                }

                fprintf(csv, "%d,\"%s\",%s,%d,%d,%s,%d,%.3f,%.6f,%.6f,%.6f,%.6f,%d,%d\n",
                        g_batch_id, combo->label, a->name, r + 1, pos + 1,
                        route_name(route), port, t_start,
                        rc == 0 ? t.ch_prep_ms : 0.0, rc == 0 ? t.post_sh_ms : 0.0,
                        wire, rc == 0 ? t.total_ms : 0.0,
                        rc == 0 ? t.pool_hit : 0, rc == 0 ? 1 : 0);
            }
        }
        fflush(csv);

        /* Console summary (medians only; use analyze_interleaved.py for inference) */
        double base_total = 0.0, base_crypto = 0.0;
        int have_base_here = 0;
        for (int i = 0; i < g_n_arms; i++) {
            if (strcmp(g_arms[i]->name, "base") == 0 && n_valid[i] > 0) {
                base_total  = median_of(total_s[i], n_valid[i]);
                base_crypto = median_of(crypto_s[i], n_valid[i]);
                have_base_here = 1;
            }
        }
        printf("  %-9s %6s %6s %6s | %10s %10s | %10s %10s\n",
               "arm", "ok", "fail", "hit%", "crypto p50", "dCrypto", "total p50", "dTotal");
        for (int i = 0; i < g_n_arms; i++) {
            double mc = median_of(crypto_s[i], n_valid[i]);
            double mt = median_of(total_s[i], n_valid[i]);
            double hit = n_valid[i] ? 100.0 * n_hit[i] / n_valid[i] : 0.0;
            if (have_base_here)
                printf("  %-9s %6d %6d %5.1f%% | %10.4f %+10.4f | %10.4f %+10.4f\n",
                       g_arms[i]->name, n_valid[i], n_fail[i], hit, mc, mc - base_crypto, mt, mt - base_total);
            else
                printf("  %-9s %6d %6d %5.1f%% | %10.4f %10s | %10.4f %10s\n",
                       g_arms[i]->name, n_valid[i], n_fail[i], hit, mc, "-", mt, "-");
            if (g_arms[i]->client_pool && n_valid[i] > 0 && hit < 99.9)
                printf("    [!] arm '%s': client pool hit rate %.1f%% < 100%% (increase --capacity)\n",
                       g_arms[i]->name, hit);
        }
        printf("\n");
    }

    fclose(csv);
    printf("[✔] Raw interleaved CSV exported -> %s\n", g_raw_csv);

    /* Sidecar metadata for reproducibility */
    char meta_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s.meta.json", g_raw_csv);
    FILE *mf = fopen(meta_path, "w");
    if (mf) {
        fprintf(mf, "{\n  \"batch\": %d,\n  \"host\": \"%s\",\n  \"port_inline\": %d,\n  \"port_pooled\": %d,\n",
                g_batch_id, g_host, g_port_inline, g_port_pooled);
        fprintf(mf, "  \"rounds\": %d,\n  \"warmup\": %d,\n  \"seed\": %llu,\n  \"kdf\": \"%s\",\n",
                g_rounds, g_warmup, (unsigned long long)g_seed, g_kdf);
        fprintf(mf, "  \"client_pool_capacity\": %zu,\n  \"client_logical_cores\": %d,\n  \"client_virtualized\": %d,\n",
                need_client_pool ? eff_cap : (size_t)0, hp->logical_cores, hp->is_virtualized);
        fprintf(mf, "  \"arms\": [");
        for (int i = 0; i < g_n_arms; i++)
            fprintf(mf, "\"%s\"%s", g_arms[i]->name, i + 1 < g_n_arms ? ", " : "");
        fprintf(mf, "]\n}\n");
        fclose(mf);
    }

    for (int i = 0; i < g_n_arms; i++) { free(crypto_s[i]); free(total_s[i]); }
    if (need_client_pool) key_pool_destroy();
    engine_shutdown();
    printf("[✔] Interleaved benchmark completed successfully.\n");
    return 0;
}
