#!/usr/bin/env bash
# experiments/start_dual_servers.sh
# ═══════════════════════════════════════════════════════════════════════════
# Starts TWO unmodified ./server processes on the SERVER machine so the
# client can toggle the server-side key pool per handshake by choosing a port:
#
#     inline keygen  : ./server                                   --port 4444
#     pooled keygen  : ./server --precompute --capacity N         --port 4445
#
# Press Ctrl-C to stop both.
# ═══════════════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN="${REPO_ROOT}/c_dispatch/server"

PORT_INLINE=4444
PORT_POOLED=4445
CAPACITY=1024
LISTEN_HOST="0.0.0.0"
CONTROL_NO_POOL=0
LOG_DIR="${REPO_ROOT}/results/server_logs"

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]
  --port-inline <P>   Port of the inline-keygen server   (default ${PORT_INLINE})
  --port-pooled <P>   Port of the pooled server          (default ${PORT_POOLED})
  --capacity <N>      Server pool slots per suite        (default ${CAPACITY})
  --listen <ADDR>     Listen address                     (default ${LISTEN_HOST})
  --control-no-pool   Start BOTH servers with inline keygen. Use as a validation run:
                      server-pool arms (srvpool/full_*) must then show ~0 server-side effect,
                      proving the two-port design itself introduces no bias.
  -h, --help
Capacity guidance: per batch the pooled server serves
  (#arms using the server pool) x (rounds + warmup) handshakes per suite;
  with the default arms (srvpool, full_par, full_ada), rounds=200, warmup=5
  that is 615, so 1024 is sufficient.
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port-inline) PORT_INLINE="$2"; shift 2 ;;
        --port-pooled) PORT_POOLED="$2"; shift 2 ;;
        --capacity)    CAPACITY="$2"; shift 2 ;;
        --listen)      LISTEN_HOST="$2"; shift 2 ;;
        --control-no-pool) CONTROL_NO_POOL=1; shift ;;
        -h|--help)     usage ;;
        *) echo "[!] Unknown argument: $1"; usage ;;
    esac
done

if [[ ! -x "${BIN}" ]]; then
    echo "[!] ${BIN} not found. Run 'make all' in c_dispatch first."
    exit 1
fi
if [[ "${PORT_INLINE}" == "${PORT_POOLED}" ]]; then
    echo "[!] --port-inline and --port-pooled must differ."
    exit 1
fi

mkdir -p "${LOG_DIR}"

PIDS=()
cleanup() {
    echo ""
    echo "[*] Stopping servers..."
    for p in "${PIDS[@]:-}"; do
        [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[*] Starting inline-keygen server on ${LISTEN_HOST}:${PORT_INLINE}"
"${BIN}" --host "${LISTEN_HOST}" --port "${PORT_INLINE}" \
    > "${LOG_DIR}/server_inline_${PORT_INLINE}.log" 2>&1 &
PIDS+=("$!")

if (( CONTROL_NO_POOL )); then
    echo "[*] CONTROL MODE: second server (:${PORT_POOLED}) started WITHOUT --precompute"
    "${BIN}" --host "${LISTEN_HOST}" --port "${PORT_POOLED}" \
        > "${LOG_DIR}/server_pooled_${PORT_POOLED}.log" 2>&1 &
else
    echo "[*] Starting pooled server (capacity ${CAPACITY}/suite) on ${LISTEN_HOST}:${PORT_POOLED}"
    "${BIN}" --precompute --capacity "${CAPACITY}" --host "${LISTEN_HOST}" --port "${PORT_POOLED}" \
        > "${LOG_DIR}/server_pooled_${PORT_POOLED}.log" 2>&1 &
fi
PIDS+=("$!")

# Wait for the pooled server to finish pre-computation and start listening
echo "[*] Waiting for pooled server to finish pre-computing its key table..."
for _ in $(seq 1 600); do
    if grep -q "Server listening" "${LOG_DIR}/server_pooled_${PORT_POOLED}.log" 2>/dev/null; then
        break
    fi
    sleep 0.5
done

if ! grep -q "Server listening" "${LOG_DIR}/server_pooled_${PORT_POOLED}.log" 2>/dev/null; then
    echo "[!] Pooled server did not start; see ${LOG_DIR}/server_pooled_${PORT_POOLED}.log"
    exit 1
fi

echo ""
echo "[✔] Both servers ready:"
echo "      inline : :${PORT_INLINE}"
echo "      pooled : :${PORT_POOLED} (capacity ${CAPACITY}/suite)"
echo "    Logs   : ${LOG_DIR}"
echo "    Now run experiments/run_interleaved_lan.sh on the CLIENT machine."
echo "    Press Ctrl-C to stop."

wait
