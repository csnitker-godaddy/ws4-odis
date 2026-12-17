# OpenShell-gated agent

The optional enforced extension of the local Router demo: an agent whose tool calls are gated by a
**Vault-issued, offline-verified** APF bundle, with **OpenShell** as the substrate that
makes the gate *enforcing* rather than advisory.

```
agent (MCP client)                ← runs INSIDE an OpenShell sandbox; its network
   │  MCP over HTTP                  policy (policy.yaml) allows egress ONLY to the
   ▼                                 Router. Default-deny blocks the vendor, the
ODIS Router  (MCP server)            provider, and the internet.
   │  policy gate — the bundle's Rego, evaluated by OPA
   │  the bundle was MINTED + transit-SIGNED by Vault; the Router verified
   │  its ed25519 signature OFFLINE before trusting it (no Vault at gate time)
   ▼
vendor MCP server                 ← holds its own provider credential; the Router
                                     forwards only allowed, obligation-checked calls
```

## What it does

`mise run demo-openshell` runs the agent **inside an OpenShell sandbox** whose egress is
locked to the Router only — so a direct call to the vendor is **actually blocked** by the
sandbox's proxy, making the Router the agent's sole path to a tool. The pipeline: Vault mints
+ transit-signs a bundle → the Router offline-verifies the ed25519 signature → gates an
allowed call (`update_issue(APF-123)`, labels-only) and a denied one (`update_issue(OTHER-1)`).

> Want the gate's *logic* with **zero infra** (no Docker/OpenShell)? Run `mise run demo`
> — the same gate against an in-process stub. This example is the *enforced* version.

## Run the ANS signer locally on macOS

A receiving service needs to know which agent sent an update. ODIS can
prove the caller’s public ANS identity while keeping the internal delegation,
bearer and signing key on the caller’s side.

OpenShell restricts the agent to the Router. The Router checks the caller and
evaluates the Vault-signed grant with OPA. For an allowed action, the
[Bridge presenter](ans_demo.py) rechecks delegation and signs the final HTTPS
request. The [receiver](ans_partner.py) verifies the proof, receipt and status
token, checks for replay and applies its own ticket policy.

| Ticket | ODIS | Receiver |
| --- | --- | --- |
| `APF-123` | Allows and signs | Verifies the caller and updates the labels in memory (200) |
| `OTHER-1` | Denies before signing | Receives no request |
| `APF-222` | Allows and signs | Verifies the caller and denies access to this ticket (403) |

From `contract-harness`, with the default Podman machine running, choose one mode.

```bash
# Generate a caller and signed evidence locally. No ANS services required.
bash examples/openshell-gated-agent/run-ans.sh

# Use an enrolled caller and a running transparency log.
bash examples/openshell-gated-agent/run-ans.sh --local-tl
```

The launcher needs `uv`, Go, Vault, OPA and matching OpenShell CLI, gateway and
Podman driver binaries. On Apple Silicon, unpack the `openshell`,
`openshell-gateway` and `openshell-driver-podman` Darwin archives from the
[OpenShell release](https://github.com/ai-openshell/openshell/releases/tag/v0.1.12)
onto your PATH or into `build/ans-local/bin`. Tested with OpenShell 0.1.12,
Podman 5.7.1 and Python 3.12. Leave loopback ports 17670,
8088 and 8099 free. The temporary gateway is removed on exit. The image is cached.

`build/ans-local/last-run.txt` contains the latest trace. The demo appends
events to `build/ans-local/audit.jsonl`. Each signed request links the
Router’s correlation ID to a SHA-256 fingerprint of the proof, the partner’s
request ID when available, and the HTTP status. A missing status leaves the
outcome unknown. The presenter never retries a signed update or follows redirects.

```text
PASS — 3 tool calls, 2 signatures, 1 update, 1 Router denial, 1 partner denial
```

### How the registration selects the signer

[agent-registration.json](agent-registration.json) illustrates
[ODIS #46](https://github.com/cosai-oasis/ws4-odis/issues/46) using the
[proposed §6.1 extension format](https://github.com/cosai-oasis/ws4-odis/pull/38).
Each entry in `extensions.ans-v1.bindings` associates the internal agent with
a public ANS name, registration UUID and registry alias. The presenter requires
one matching binding in the registry selected by [ans-presenter.json](ans-presenter.json).
The identity certificate and key paths are relative to that configuration directory.

The signed grant supplies the HTTPS URL. TLS authenticates the server. The receiver
can accept an ANS-signed request without an ANS registration of its own. The
presenter and receiver use the [Python SDK](https://github.com/csnitker-godaddy/ans-sdk-python)
pinned in the harness for [Method B profile 1](https://github.com/agentnameservice/ans-spec/blob/spec-v0.1/spec/ans-6-agent-authentication.md#75-binding-to-the-ans-identity).
The identity certificate must contain the full versioned ANS URI.

The harness uses a short-lived test bearer, an ODIS registration snapshot
and local delegation state. The Router and presenter consult the same state.
There is no live withdrawal feed, Passport attestation or full Delegation
Record. The HTTPS receiver runs in the same process with the caller log’s
public keys and a process-local replay cache.

### Use a local ANS registration

Enroll once outside ODIS. In a dedicated [ANS reference checkout](https://github.com/agentnameservice/ans),
run `bash scripts/demo/start.sh --keep` with the default no-op DNS verifier.
The registration script replaces that checkout's demo CSR files. Set `ANS` to
its absolute path and run this Bash block from `contract-harness` with `jq`,
`curl` and `openssl` available.

```bash
(
  set -eo pipefail
  umask 077
  example="$PWD/examples/openshell-gated-agent"
  dir="$PWD/build/ans-local/registration"
  mkdir -p "$PWD/build/ans-local"
  mkdir "$dir"
  cd "$ANS"
  source scripts/demo/common.sh
  host="odis-jira-$(openssl rand -hex 4).example.test"
  id=$(AGENT_HOST="$host" AGENT_VERSION=1.0.0 bash scripts/demo/register.sh --v2)
  jq --arg id "$id" --arg name "ans://v1.0.0.$host" \
    '.extensions["ans-v1"].bindings[0] |= (.registration_id = $id | .ans_name = $name)' \
    "$example/agent-registration.json" > "$dir/agent-registration.json"
  cp "$example/ans-presenter.json" data/demo/csr/identity.key "$dir/"
  curl -fsS -H "Authorization: Bearer $RA_API_KEY" \
    "$RA_URL/v2/ans/agents/$id/certificates/identity" |
    jq -er '.[0].certificatePEM' > "$dir/identity.pem"
)
```

For an existing demo directory, use the current [ans-presenter.json](ans-presenter.json)
with the log's `url` and `origin`. No manual root-key download is needed.
Use `--local-tl DIR` for a different directory or `--tl-port PORT` for a different
loopback port. Only the TL needs to stay up after enrollment. To restart it alone,
run `bin/ans-tl --config data/demo/demo-tl.yaml` from the ANS checkout.

### What the transparency log supplies

At startup the [presenter](ans_config.py) reads `/root-keys` from the configured
log, then retrieves the caller’s signed status token and receipt. Remote logs
require HTTPS. The reference demo also accepts HTTP on literal loopback addresses.
An unfamiliar signing key triggers a rate-limited refresh from the same log.
For static trust, set `root_keys` in the registry entry to a local verifier file.

The [SDK integration](../../src/odis_harness/bridge/ans.py) refreshes status
in the background at the token’s midpoint. The signed lifetime governs ANS
status independently of ODIS delegation withdrawal. A cached token never extends
its own expiry. The presenter checks the current certificate binding before
each signature. The SDK processes the receipt locally without fetching a
checkpoint. If live setup fails, the demo stops.

## Run the original Docker demo without ANS

**Prerequisites** — first complete the root README's quick demo so the mise-managed
toolchain and project are installed. No OpenShell source checkout is required.

- A **running OpenShell gateway** — brought up from the *published* image:
  ```bash
  bash examples/openshell-gated-agent/gateway/setup.sh          # pulls ghcr.io/nvidia/openshell/gateway, generates JWT keys
  mise run openshell-connect                                  # registers/selects the gateway named `odis`
  ```
- **Docker** and **OpenSSL** (the gateway builds the sandbox image, runs sandbox
  containers, and generates local gateway keys), plus
  `vault` + the built `apf-bundle-issuer` plugin + `opa` (as for any Vault path). The
  `openshell` CLI is provided by mise (`pipx:openshell`), pinned to the same version as the
  gateway image in `gateway/docker-compose.yml` — the CLI and the gateway it drives run one
  version. Override the gateway with `IMAGE_TAG` to try another.
- **Host port 8080 free.** The sandbox→gateway callback dials
  `host.openshell.internal:8080` through the host-published mapping, so the gateway
  must own host port 8080 — `setup.sh` fails fast when something else holds it.
  That name resolves to the gateway address of the `openshell-docker` network sandboxes
  run on, not to loopback, so `setup.sh` also creates that network up front and writes a
  `docker-compose.override.yml` publishing the control plane on it. Without that address
  published, sandbox provisioning fails with `Policy fetch failed`.

**Run:**

```bash
mise run demo-openshell
```

Abbreviated output (build/provisioning lines omitted):

```text
[vault] minted + transit-signed + offline-verified bundle 'odis-openshell-demo'
[router] serving on 0.0.0.0:8088 (reachable from the sandbox)
[openshell] running the agent INSIDE the sandbox...
[agent] Direct connection to host.openshell.internal:8099 failed (...)
[agent] Connected to the ODIS Router over MCP at http://host.openshell.internal:8088/mcp/
[agent] Available tools: jira-prod.update_issue
[agent → Router] jira-prod.update_issue  issue=APF-123  labels=[odis-demo]
[Router → agent] vendor updated APF-123
[agent → Router] jira-prod.update_issue  issue=OTHER-1  labels=[x]
[Router → agent] refused: deny
DEMO PASS
```

The sandbox image (`sandbox/Dockerfile`) bakes the MCP client in at build time — it has to,
because the running sandbox is egress-locked and cannot reach PyPI. The agent itself
(`sandbox/agent.py`) is uploaded into `/tmp` at runtime and run with the sandbox's python.

## OpenShell's role — and the honesty boundary

The policy gate is only **enforcing** because the substrate stops the agent reaching the
vendor directly. OpenShell's sandbox is **default-deny outbound** with an L7 proxy that
intercepts every CONNECT; `policy.yaml` authorizes the agent's **one** egress — the Router
— so a direct call to the vendor is refused (see the failed connection above). Take the
substrate away and the gate becomes advisory: an agent could just skip the Router.

The sandbox bounds the **agent**. The original Docker example binds both the
Router and the vendor stub to `0.0.0.0` and serves the MCP surface with no inbound verifier
(`requires_authenticated_caller=False`), so for as long as a run lasts the Router answers any
host that can route to this machine, unauthenticated.

A loopback bind genuinely would not work for the Router: the sandbox reaches it over the
`openshell-docker` bridge, arriving from that network rather than from `127.0.0.1`. But that
rules out loopback, not everything narrower — `gateway/setup.sh` already computes the bridge's
gateway address for its own callback publish, and the vendor stub is only ever called by the
Router over loopback. So each could bind to one address instead of all of them. Binding both
to `0.0.0.0` is a convenience of this example, not a requirement of the substrate.

It is acceptable here only because the vendor is an in-process stub holding no credential.
A deployment forwarding to a production vendor must arm `--inbound-key` and bind narrowly;
both are follow-ups, and the startup banner states the posture in force.

Boundary, stated plainly: current OpenShell can enforce MCP methods and tool names at L7,
but not tool-argument constraints. This example intentionally uses a host-scoped allow to
make the Router the only reachable MCP endpoint. The Router then demonstrates the extra
layer this project is about: a signed Authority Grant, OPA decisions, and argument-level
action limits. OpenShell forces the path; the Router applies the signed semantic policy.

## Cleanup

The demo deletes its sandbox. Stop the local gateway when you are done:

```bash
docker compose -f examples/openshell-gated-agent/gateway/docker-compose.yml down
```

## Files

| Path | Purpose |
|------|---------|
| `run-ans.sh` | Local OpenShell launcher and trace capture for the ANS demo. |
| `ans_demo.py` | ODIS presenter, policy trace and end-to-end checks. |
| `agent-registration.json` | Sample ODIS registration with an optional ANS binding. |
| `ans-presenter.json` and `ans_config.py` | Host settings and local registration loading. |
| `ans_fixture.py` | Generated ANS evidence and the local partner TLS certificate. |
| [Bridge ANS modules](../../src/odis_harness/bridge/) | Caller registration, evidence refresh and Method B signing. |
| `ans_partner.py` | Local HTTPS partner, ANS verification and ticket policy. |
| `openshell_demo.py` | The demo — agent inside an OpenShell sandbox (egress enforced). |
| `policy.yaml` | OpenShell network policy: the agent's only egress is the Router (`host.openshell.internal:8088`). |
| `sandbox/Dockerfile` | Sandbox image = base + the MCP client (baked at build time). |
| `sandbox/agent.py` | The agent run inside the sandbox: blocked-vendor check + allow/deny calls through the Router. |
| `gateway/` | Repo-free local gateway: `docker-compose.yml` + `gateway.toml` + `setup.sh` (pulls the published image). |

## Provenance of the pieces

- The bundle is **issued by the `apf-bundle-issuer` Vault plugin** (`vault/` + `vault-plugin/`)
  — minted, mapped from the workload JWT, and transit-signed.
- The Router, policy gate (OPA), discovery, and audit are the harness core
  (`src/odis_harness/`); the agent uses the official MCP SDK client.
- The Docker demo’s OpenShell **gateway runs from the published image** (`ghcr.io/nvidia/openshell/gateway`);
  the **CLI** is installed via mise (`pipx:openshell`) — neither needs the OpenShell source.
