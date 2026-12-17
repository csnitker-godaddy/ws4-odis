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

An OpenShell agent asks the ODIS Router to update two issues. The Router allows
a label change on `APF-123`. The [Bridge presenter](ans_demo.py) authenticates the
partner, then signs the update with the local agent's ANS identity key. The
[partner](ans_partner.py) verifies the caller, applies its own policy and updates
the ticket in memory. The Router denies `OTHER-1` before contacting the partner.

From `contract-harness`, with the default Podman machine running, choose one mode.

```bash
# Generate both sides locally. No ANS services.
bash examples/openshell-gated-agent/run-ans.sh

# Use one caller with two partners registered on different generated logs.
bash examples/openshell-gated-agent/run-ans.sh --partner east west

# Use an existing caller registration and a running local transparency log.
bash examples/openshell-gated-agent/run-ans.sh --local-tl --partner east west
```

The launcher needs `uv`, Go, Vault, OPA and matching OpenShell CLI, gateway and
Podman driver binaries. On Apple Silicon, unpack the `openshell`,
`openshell-gateway` and `openshell-driver-podman` Darwin archives from the
[OpenShell release](https://github.com/ai-openshell/openshell/releases/tag/v0.1.12)
onto your PATH or into `build/ans-local/bin`. Tested with OpenShell 0.1.12,
Podman 5.7.1 and Python 3.12. Leave loopback ports 17670,
8088 and 8099 free. The temporary gateway is removed on exit. The image is cached.

The default partner is `east`. Each selected partner gets a separate Vault grant,
Router and sandbox run. The caller registration and signer stay the same.
`build/ans-local/last-run.txt` shows the verification order and links the Router
correlation ID, proof ID (`jti`) and partner request ID. Each successful run ends with

```text
PASS — 2 tool calls, 1 signature, 1 mutually verified HTTPS update, 1 Router denial
```

### How the registration selects the signer

[agent-registration.json](agent-registration.json) illustrates
[ODIS #46](https://github.com/cosai-oasis/ws4-odis/issues/46) using the
[proposed §6.1 extension format](https://github.com/cosai-oasis/ws4-odis/pull/38).
Each entry in `extensions.ans-v1.bindings` associates the internal agent with
a public ANS name, registration UUID and registry environment. The field names
are proposed. This presenter requires exactly one binding in its selected environment.

[ans-presenter.json](ans-presenter.json) selects the caller's registry, identity
certificate, key and Method B revision. Paths are relative to the configuration
directory. These files stay on the host. OpenShell only permits MCP traffic to
the Router.

The verified bearer subject and Vault-signed grant must match the registered
agent. The Router runs OPA and enforces the grant's action limits. The partner
gets the public proof and evidence. The bearer, internal identifiers and ANS
private key stay on the caller's side.

The harness uses a trusted local snapshot of the ODIS record and a short-lived
test bearer. It does not implement a registration service, authenticated record
refresh, Passport attestation or a full Delegation Record. The partner runs in
the same process with an in-memory replay cache.

### How the presenter verifies partners

The grant authorizes an exact HTTPS URL. [ans-trust.json](ans-trust.json)
lists the transparency logs the organization trusts for remote agents. The
Bridge can verify a new partner on any of those logs without a directory of
partner names, registration IDs or log assignments.

The [presenter](../../src/odis_harness/bridge/ans_peer.py) sends a bodyless
`HEAD` to the approved URL. The receipt's issuer selects a trusted log.
If the receipt omits the issuer, its key ID must match exactly one cached log.
The Bridge verifies the receipt and ACTIVE status under that same log,
matches the registered host to the URL and checks the live TLS certificate
against `validServerCerts`. Normal TLS chain and hostname checks also apply.
The presenter signs and sends the update on that connection. The response
must verify under the same log and registration as the initial check.

If a policy requires a particular registration, add an optional `pins` map
to [ans-trust.json](ans-trust.json). Each key is an exact canonical HTTPS URL.
Its value specifies `registry`, `ans_name` and `registration_id`. A pin can
restrict an authorized destination. It cannot add a trusted log or authorize a URL.

For a URL with no pin, `unpinned_partners` in [ans-trust.json](ans-trust.json)
says what the partner must prove. `badge` (the default) also reads the host's
`_ans-badge` TXT record and accepts only a registration that record names, on
the log it names. That refuses a registration for the host on a second trusted
log and a superseded registration the host no longer publishes. `evidence`
accepts any registration on a trusted log whose host and server certificate
match, with no DNS lookup. `refuse` never contacts a URL that has no pin. A pin
skips the DNS lookup in every setting. Neither `badge` nor `evidence` catches a
host re-registered by a new owner, who controls its DNS as well: only a pin, or
an expected registration carried in the Router's grant, does. Without DNSSEC
the `_ans-badge` answer can be spoofed
([ANS-6 §11.4](https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-6-agent-authentication.md));
the list of trusted logs bounds what a spoofed answer can name. The generated
demonstration answers these lookups from its own fixtures.

The partner proves its registration in one of two ways. If its `HEAD` response
carries `X-SCITT-Receipt` or `X-ANS-Status-Token`, the Bridge uses those headers
and nothing else, so a missing or invalid header is refused. If it carries
neither, the Bridge follows the badge tier of
[ANS-6 §5.1](https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-6-agent-authentication.md):
it looks up the `_ans-badge` TXT record for the host (over DNS over HTTPS by
default), takes only a badge URL on a configured log, fetches that
registration's receipt and status token from the log, and checks them against
the served certificate exactly as for headers. `agent.webmesh.ai` sends no
headers and verifies this way. A partner with neither is not contacted further.

The Bridge rejects missing or invalid evidence,
does not follow redirects and never retries a signed update. If the final
response fails verification, the partner may already have applied the change.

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

The sample configuration pins [Method B revision 1](https://github.com/agentnameservice/ans-spec/blob/spec-v0.1/spec/ans-6-agent-authentication.md#75-binding-to-the-ans-identity)
for a dedicated certificate with the full versioned ANS URI. Use
`--local-tl --profile 2` for [revision 2](https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-6-agent-authentication.md#75-binding-to-the-ans-identity)
with a matching DNS SAN. Revision 2 also signs the registration ID and status
digest. The enrollment API's `--v2` flag is independent of this choice.
The generated example uses revision 2.

### Use existing partner registrations

`--local-tl` controls the caller. To host local test services with existing
registrations, pass `--partner-tl DIR`. Copy two files into that directory.

- In [ans-trust.json](ans-trust.json), set each trusted log's `url` and
  signed-note `origin` for the Bridge.
- In [partner-fixtures.json](partner-fixtures.json), give each test server
  its own binding and `https://<registered-host>:8099/update_issue` URL.
  The server uses that binding to fetch its receipt and status token.

The [loopback fixture](ans_fixture.py) hosts each partner in turn. It needs
`DIR/<partner>/server.pem` containing that partner's server certificate and
matching private key, plus `DIR/<partner>/server-root.crt` for the test CA.
Keep these under the ignored `build/` directory. Only the fixture needs server
key material. It routes the DNS names to loopback while retaining the original
TLS server name, HTTP host and signed URL. For an independently hosted service,
[`TrustConfig.peer`](ans_config.py) takes only the destination URL and the
logs opened by `TrustConfig.open_logs`.

With the reference RA, use the first `certificatePEM` from
`GET /v2/ans/agents/{agentId}/certificates/server` and append
`data/demo/csr/server.key` before enrolling another agent. The demo CA is
`data/demo/ra/server-ca/server-root.crt`.

```bash
bash examples/openshell-gated-agent/run-ans.sh --local-tl \
  --partner-tl build/ans-local/partners --partner east west
```

### What the TL supplies

At startup each [trusted log](../../src/odis_harness/bridge/ans_log.py) supplies
`/root-keys`. Use HTTPS for remote logs. HTTP is limited to literal loopback
addresses. An unknown key ID triggers one refresh, limited to once every five
minutes per log. Keys stay scoped to that log. Refreshes retain earlier keys,
including on failure. Set `root_keys` to a verifier file for static pins instead.

The Bridge caches the ten most recent signed checkpoints per partner log at
startup. If a verified receipt refers to an uncached tree size, the Bridge
fetches that signed checkpoint from the trusted log and caches it. The request
stops if the Bridge cannot verify inclusion. This lookup uses the tree size
only. The caller's own receipt and checkpoint load separately at startup.

The [caller](../../src/odis_harness/bridge/ans_status.py) refreshes its status
token halfway through the signed lifetime. A reused token or transient error
causes a retry without extending expiry. HTTP 410, invalid evidence or removal
of the caller certificate stops signing. The short-lived partner fixture loads
its own receipt and status at startup. Live inputs never fall back to generated
evidence.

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
| `ans-trust.json` | Shared trusted logs and optional registration pins. |
| `partner-fixtures.json` | Registrations used to host the local HTTPS test services. |
| `ans_fixture.py` | Generated ANS evidence and the local partner TLS certificate. |
| [Bridge ANS modules](../../src/odis_harness/bridge/) | Registration binding, TL trust, partner authentication, status refresh and Method B signing. |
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
- The OpenShell **gateway runs from the published image** (`ghcr.io/nvidia/openshell/gateway`);
  the **CLI** is installed via mise (`pipx:openshell`) — neither needs the OpenShell source.
