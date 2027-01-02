#!/bin/sh
# Failsafe process launcher for standalone `aixnn-opaque-relay` containers & bare-metal nodes.
# Supports in-place signed binary upgrades without mounting host docker.sock and rolls back
# automatically to `.prev` (or image binary) if a newly installed binary crashes on startup.
set -eu

IMAGE_BIN="/usr/local/bin/aixnn-opaque-relay"
STATE_DIR="${AIXNN_RELAY_STATE_DIR:-/var/lib/aixnn-relay}"
ACTIVE_BIN="${STATE_DIR}/bin/aixnn-opaque-relay"
PREV_BIN="${STATE_DIR}/bin/aixnn-opaque-relay.prev"
RESTART_EXIT_CODE=75
MIN_HEALTHY_UPTIME_SEC=5

child_pid=""

forward_signal() {
    if [ -n "${child_pid}" ]; then
        kill "-$1" "${child_pid}" 2>/dev/null || true
        wait "${child_pid}" 2>/dev/null || true
    fi
    exit 0
}

trap 'forward_signal TERM' TERM
trap 'forward_signal INT' INT

while true; do
    USING_DOWNLOADED=0
    BIN_TO_RUN="${IMAGE_BIN}"
    if [ -x "${ACTIVE_BIN}" ]; then
        BIN_TO_RUN="${ACTIVE_BIN}"
        USING_DOWNLOADED=1
    fi

    START_TS=$(date +%s)
    set +e
    "${BIN_TO_RUN}" "$@" &
    child_pid=$!
    wait "${child_pid}"
    EXIT_CODE=$?
    set -e
    child_pid=""
    END_TS=$(date +%s)
    UPTIME=$((END_TS - START_TS))

    # 75 indicates controlled shutdown right after staging a verified self-update.
    if [ "${EXIT_CODE}" -eq "${RESTART_EXIT_CODE}" ]; then
        echo "[relay-launcher] restarting immediately into newly installed binary"
        continue
    fi

    # Graceful exits (0, SIGINT=130, SIGTERM=143) terminate container cleanly.
    if [ "${EXIT_CODE}" -eq 0 ] || [ "${EXIT_CODE}" -eq 130 ] || [ "${EXIT_CODE}" -eq 143 ]; then
        exit "${EXIT_CODE}"
    fi

    # If a downloaded update crashes within startup grace period, automatically roll back.
    if [ "${USING_DOWNLOADED}" -eq 1 ] && [ "${UPTIME}" -lt "${MIN_HEALTHY_UPTIME_SEC}" ]; then
        echo "[relay-launcher] downloaded binary exited ${EXIT_CODE} after ${UPTIME}s; rolling back" >&2
        if [ -x "${PREV_BIN}" ]; then
            mv -f "${PREV_BIN}" "${ACTIVE_BIN}"
        else
            rm -f "${ACTIVE_BIN}"
        fi
        sleep 1
        continue
    fi

    exit "${EXIT_CODE}"
done
