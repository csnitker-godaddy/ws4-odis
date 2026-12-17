#!/usr/bin/env bash
# Run with the native OpenShell Podman driver on macOS.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$PWD/build/ans-local/bin:$PATH"
demo=examples/openshell-gated-agent
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    exec uv run --locked "$demo/ans_demo.py" --help
fi

for tool in podman openshell openshell-gateway openshell-driver-podman opa vault uv go; do
    command -v "$tool" >/dev/null || { echo "Missing $tool. See $demo/README.md." >&2; exit 1; }
done
socket=$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')
if [[ ! -S "$socket" ]]; then
    echo "Start the local Podman machine first with podman machine start." >&2
    exit 1
fi
uv sync --locked --quiet
(cd vault-plugin && go build -o dist/apf-bundle-issuer .)
podman build --quiet --pull=missing -t localhost/odis-ans-agent:local \
    -f "$demo/sandbox/Containerfile" "$demo/sandbox" >/dev/null

# A short path keeps the driver's Unix socket under the macOS length limit.
umask 077
run=$(mktemp -d /tmp/odis-ans.XXXXXXXX)
export XDG_CONFIG_HOME="$run/config" XDG_STATE_HOME="$run/state"
export XDG_DATA_HOME="$PWD/build/ans-local/data" XDG_CACHE_HOME="$run/cache"
export OPENSHELL_PODMAN_SOCKET="$socket"
unset OPENSHELL_GATEWAY OPENSHELL_GATEWAY_ENDPOINT
# shellcheck disable=SC2329  # Bash invokes this function through the EXIT trap.
cleanup() {
    if [[ -n "${gateway_pid:-}" ]]; then
        kill "$gateway_pid" 2>/dev/null || true
        wait "$gateway_pid" 2>/dev/null || true
    fi
    rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

tls="$XDG_STATE_HOME/openshell/tls"
openshell-gateway generate-certs --output-dir "$tls" --server-san host.containers.internal
openshell-gateway --compute-driver podman --bind-address 127.0.0.1 --port 17670 \
    --log-level warn >"$run/gateway.log" 2>&1 &
gateway_pid=$!
if ! openshell gateway add https://127.0.0.1:17670 --local --name openshell >"$run/register.log" 2>&1; then
    cat "$run/register.log" >&2
    exit 1
fi
for _ in {1..40}; do
    kill -0 "$gateway_pid" 2>/dev/null || break
    if openshell status 2>/dev/null | grep -q 'Connected'; then
        mkdir -p build/ans-local
        trace=build/ans-local/last-run.txt
        {
            echo "[OpenShell] Local Podman gateway ready"
            .venv/bin/python -u "$demo/ans_demo.py" "$@"
        } | tee "$trace"
        echo "Full demo output saved to $PWD/$trace"
        exit 0
    fi
    sleep 0.25
done
echo "Local OpenShell gateway did not start on 127.0.0.1:17670." >&2
tail -n 12 "$run/gateway.log" >&2
exit 1
