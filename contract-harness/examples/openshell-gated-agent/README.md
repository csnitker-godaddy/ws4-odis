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

From `contract-harness`, with the default Podman machine running, use

```bash
bash examples/openshell-gated-agent/run-ans.sh
```

The terminal shows both calls as they happen. Each run replaces
`build/ans-local/last-run.txt` with the same trace. It includes the public registration
ID, proof ID and local audit IDs. It omits the bearer, raw proofs and private keys.

The launcher uses `uv`, Go for the Vault plugin build, Vault, OPA and matching OpenShell
CLI, gateway and Podman driver binaries. It looks in `build/ans-local/bin` first.
Tested with OpenShell 0.1.12, Podman 5.7.1 and Python 3.12. Leave loopback ports 17670,
8088 and 8099 free. The launcher creates a temporary mTLS gateway and removes it on exit.
The sandbox image is cached locally.

1. The agent runs inside OpenShell. It checks that a direct connection to the partner
   fails, then connects to the ODIS Router over MCP with a short-lived test bearer.
2. The Router verifies the bearer and uses OPA to apply a Vault-signed grant. It
   allows a label update on `APF-123`. The [Bridge presenter](ans_demo.py) uses
   [AnsSigner](../../src/odis_harness/bridge/ans.py) to sign the final HTTPS request
   with the registration's key. The key stays outside the sandbox.
3. The [local partner](ans_partner.py) receives the certificate in the DPoP proof,
   the SCITT receipt and the status token over HTTPS. It checks them against the
   trusted log public key and expected registration, verifies the Method B revision 2
   proof, applies its own policy and updates the simulated ticket in memory.
4. The Router denies `OTHER-1` before signing. The demo compares the Router audit
   records with the signed proof ID (`jti`) and the partner's request ID. A passing run
   has exactly one signature and one partner request.

The demo creates a registration and one-entry transparency log locally. The workload
to ANS mapping is configured in the demo. Passport attestation, Agent Registration
Record lookup and enrollment through a Registration Authority are outside this run.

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
| `ans_fixture.py` | Ephemeral registration, signed log evidence and partner TLS certificate. |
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
