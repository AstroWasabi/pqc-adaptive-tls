#!/usr/bin/env bash
# experiments/run_interleaved_lan.sh
# ═══════════════════════════════════════════════════════════════════════════
# Interleaved, multi-batch LAN ablation runner (CLIENT machine).
#
# Runs N independent batches of bench_interleaved. Within each batch every
# arm executes once per round in a freshly randomised order, so all arms see
# the same network/host conditions. The batch is the unit of replication for
# analysis/analyze_interleaved.py (CIs, permutation tests, noise floor).
#
# Prerequisite on the SERVER machine:
#     experiments/start_dual_servers.sh
#
# Example:
#     experiments/run_interleaved_lan.sh --host 192.168.0.42 --tag lan_wired_interleaved
# ═══════════════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN="${REPO_ROOT}/c_dispatch/bench_interleaved"

HOST=""
TAG="interleaved_run"
PORT_INLINE=4444
PORT_POOLED=4445
BATCHES=10
ROUNDS=200
WARMUP=5
COOLDOWN=10
ARMS="base,null,par,seqpool,parpool,srvpool,full_par,full_ada"
COMBO=""
KDF="sha256"
SEED_BASE=20260101
SERVER_CAPACITY=1024
ALLOW_OVERLAY=0

usage() {
    cat <<EOF
Usage: $0 --host <SERVER_IP> [OPTIONS]

  --host <IP>             Server address (required)
  --tag <NAME>            Output dir results/<NAME> (default ${TAG})
  --batches <B>           Independent batches (default ${BATCHES}; use >= 8 for usable power)
  --rounds <R>            Rounds per batch; each round = 1 handshake per arm (default ${ROUNDS})
  --warmup <W>            Untimed warmups per arm per suite (default ${WARMUP})
  --arms <a,b,...>        Arms (default ${ARMS}); see: bench_interleaved --list-arms
  --combo <substr>        Restrict to suites whose label contains <substr>
  --port-inline <P>       Inline-keygen server port (default ${PORT_INLINE})
  --port-pooled <P>       Pooled server port (default ${PORT_POOLED})
  --server-capacity <N>   Capacity the pooled server was started with (default ${SERVER_CAPACITY}); sanity check only
  --cooldown <SEC>        Pause between batches (default ${COOLDOWN}); lets pooled server refill
  --seed <S>              Base RNG seed; batch b uses S+b (default ${SEED_BASE})
  --kdf <sha256|blake3>   (default ${KDF})
  --allow-overlay         Permit running over Tailscale/VPN (NOT recommended for the paper)
  -h, --help
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)            HOST="$2"; shift 2 ;;
        --tag)             TAG="$2"; shift 2 ;;
        --batches)         BATCHES="$2"; shift 2 ;;
        --rounds)          ROUNDS="$2"; shift 2 ;;
        --warmup)          WARMUP="$2"; shift 2 ;;
        --arms)            ARMS="$2"; shift 2 ;;
        --combo)           COMBO="$2"; shift 2 ;;
        --port-inline)     PORT_INLINE="$2"; shift 2 ;;
        --port-pooled)     PORT_POOLED="$2"; shift 2 ;;
        --server-capacity) SERVER_CAPACITY="$2"; shift 2 ;;
        --cooldown)        COOLDOWN="$2"; shift 2 ;;
        --seed)            SEED_BASE="$2"; shift 2 ;;
        --kdf)             KDF="$2"; shift 2 ;;
        --allow-overlay)   ALLOW_OVERLAY=1; shift ;;
        -h|--help)         usage ;;
        *) echo "[!] Unknown argument: $1"; usage ;;
    esac
done

[[ -z "${HOST}" ]] && { echo "[!] --host is required."; usage; }

if [[ ! -x "${BIN}" ]]; then
    echo "[*] ${BIN} not found; building with Makefile.interleaved ..."
    (cd "${REPO_ROOT}/c_dispatch" && make -f Makefile.interleaved)
fi

# ── Refuse overlay networks by default (DERP relays make latency meaningless) ──
ROUTE_DEV=""
if command -v ip >/dev/null 2>&1; then
    ROUTE_DEV="$(ip route get "${HOST}" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1 || true)"
fi
if [[ "${ROUTE_DEV}" =~ ^(tailscale|tun|wg|zt|utun) ]] && (( ALLOW_OVERLAY == 0 )); then
    echo "[!] Route to ${HOST} goes through overlay interface '${ROUTE_DEV}'."
    echo "    Use the server's direct LAN IP, or pass --allow-overlay to override."
    exit 1
fi

# ── Capacity sanity check for the pooled server ──
N_SRV_ARMS=0
IFS=',' read -ra ARM_ARR <<< "${ARMS}"
for a in "${ARM_ARR[@]}"; do
    case "${a}" in srvpool|full_par|full_ada) N_SRV_ARMS=$((N_SRV_ARMS + 1)) ;; esac
done
NEEDED=$(( N_SRV_ARMS * (ROUNDS + WARMUP) + 32 ))
if (( N_SRV_ARMS > 0 && NEEDED > SERVER_CAPACITY )); then
    echo "[!] Pooled server needs >= ${NEEDED} slots/suite per batch but capacity is ${SERVER_CAPACITY}."
    echo "    Restart it with: experiments/start_dual_servers.sh --capacity ${NEEDED}  (or reduce --rounds)."
    exit 1
fi

OUT_DIR="${REPO_ROOT}/results/${TAG}"
mkdir -p "${OUT_DIR}"

# ── Environment capture (hardware/OS details reviewers asked for) ──
ENV_FILE="${OUT_DIR}/environment_client.txt"
{
    echo "date_utc: $(date -u +%FT%TZ)"
    echo "git_rev: $(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "git_branch: $(git -C "${REPO_ROOT}" branch --show-current 2>/dev/null || echo unknown)"
    echo "uname: $(uname -a)"
    echo "route_to_server_dev: ${ROUTE_DEV:-unknown}"
    command -v ip >/dev/null 2>&1 && { echo "--- ip route get ${HOST}"; ip route get "${HOST}" 2>&1 || true; }
    command -v lscpu >/dev/null 2>&1 && { echo "--- lscpu"; lscpu; echo "--- lscpu -e (CPU/core/SMT-sibling map)"; lscpu -e; }
    for f in /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor \
             /sys/devices/system/cpu/intel_pstate/no_turbo \
             /sys/devices/system/cpu/cpufreq/boost; do
        [[ -r "${f}" ]] && echo "${f}: $(cat "${f}")"
    done
    command -v gcc >/dev/null 2>&1 && echo "gcc: $(gcc --version | head -1)"
    command -v openssl >/dev/null 2>&1 && echo "openssl: $(openssl version)"
} > "${ENV_FILE}" 2>&1 || true

echo ""
echo "═══════════════════════════════════════════════════════════════════════"
echo "  Interleaved Ablation Runner"
echo "  Server      : ${HOST}  (inline :${PORT_INLINE}, pooled :${PORT_POOLED})"
echo "  Arms        : ${ARMS}"
echo "  Schedule    : ${BATCHES} batches x ${ROUNDS} rounds (each round = 1 handshake/arm/suite)"
echo "  Output      : ${OUT_DIR}"
echo "  Environment : ${ENV_FILE}"
echo "═══════════════════════════════════════════════════════════════════════"
echo ""

COMBO_ARGS=()
[[ -n "${COMBO}" ]] && COMBO_ARGS=(--combo "${COMBO}")

for (( b = 1; b <= BATCHES; b++ )); do
    BN="$(printf '%02d' "${b}")"
    CSV="${OUT_DIR}/batch_${BN}_interleaved_raw.csv"
    echo ">>> [Batch ${b}/${BATCHES}] seed=$((SEED_BASE + b))"
    (
        cd "${OUT_DIR}"   # host_profile.json lands next to the data
        "${BIN}" \
            --host "${HOST}" \
            --port-inline "${PORT_INLINE}" \
            --port-pooled "${PORT_POOLED}" \
            --rounds "${ROUNDS}" \
            --warmup "${WARMUP}" \
            --arms "${ARMS}" \
            --batch "${b}" \
            --seed "$((SEED_BASE + b))" \
            --kdf "${KDF}" \
            ${COMBO_ARGS[@]+"${COMBO_ARGS[@]}"} \
            --raw-csv "${CSV}"
    )
    if (( b < BATCHES )); then
        echo "[*] Cooldown ${COOLDOWN}s (server idle-window refill)..."
        sleep "${COOLDOWN}"
    fi
done

echo ""
echo "[✔] ${BATCHES} batches complete. Running batch-level analysis..."
python3 "${REPO_ROOT}/analysis/analyze_interleaved.py" "${OUT_DIR}" --metrics total,crypto,wire | tee "${OUT_DIR}/interleaved_report.txt"
echo "[✔] Report saved -> ${OUT_DIR}/interleaved_report.txt"
