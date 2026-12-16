"""OpenShell → ODIS Router → ANS-signing provider adapter → local HTTPS partner."""

from __future__ import annotations

import asyncio
import io
import json
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import jwt
from ans_fixture import ANS_NAME, issue_identity, partner_tls
from ans_partner import PARTNER_URL, IssueUpdate, Partner
from cryptography.hazmat.primitives.asymmetric import ec
from openshell_demo import ISSUE_PREFIX, ROUTER_PORT, SUBJECT, VENDOR_PORT, _sh, build_demo_router
from pydantic import ValidationError

from odis_harness.cli.builders import build_audit, resolve_opa_binary
from odis_harness.mcp_forwarder.identity import VERIFIED_AGENT_TYPE
from odis_harness.mcp_forwarder.inbound_auth import WorkloadJwtVerifier
from odis_harness.mcp_forwarder.policy import Decision, PolicyEvaluator
from odis_harness.mcp_forwarder.reason_codes import ReasonCode
from odis_harness.mcp_forwarder.server import build_mcp_server
from odis_harness.mcp_forwarder.transports import build_asgi_app, serving_http
from odis_harness.mcp_forwarder.vendor_client import ToolDescriptor, ToolResult, VendorUnreachable
from odis_harness.vault.dev import DevVault

if TYPE_CHECKING:
    from collections.abc import Mapping

    from odis_harness.bridge.ans import AnsSigner
    from odis_harness.bundle import Family
    from odis_harness.cli.builders import VendorClientContext
    from odis_harness.contracts import AuthzRequest
    from odis_harness.mcp_forwarder.policy import PolicyDecision

_POLICY = Path(__file__).with_name("policy.yaml")
_TOOL = ToolDescriptor(
    name="update_issue",
    description="Update issue labels",
    input_schema=IssueUpdate.model_json_schema(),
)


class DemoPolicy(PolicyEvaluator):
    """Show the real OPA decision before the Router enforces its action limits."""

    def evaluate(self, family: Family, request: AuthzRequest) -> PolicyDecision:
        actor = request.subject["agent"]
        if actor["type"] == VERIFIED_AGENT_TYPE:
            print(f"[ODIS Router] Verified test bearer for {actor['id']}")
        decision = super().evaluate(family, request)
        if decision.decision == Decision.ALLOW:
            fields = ", ".join(decision.obligations.get("allowed_fields", []))
            print(f"[OPA] ALLOW {request.verb}  permitted fields={fields}")
        elif decision.reason_code == ReasonCode.DENY:
            print(f"[OPA] DENY {request.verb}")
        else:
            print(f"[ODIS Router] Refused {request.verb} ({decision.reason_code})")
        return decision


@dataclass
class JiraPresenter:
    """Bridge-mode vendor client. Only Router-approved tool calls reach call_tool."""

    context: VendorClientContext
    signer: AnsSigner
    client: httpx.AsyncClient
    calls: dict[str, tuple[str, str | None]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        ctx = self.context
        if (
            ctx.bundle.actor != SUBJECT
            or not ctx.bundle.expires_at
            or ctx.family_name != "jira-prod"
            or ctx.family.default_mode != "strict"
            or not ctx.family.governs_tool(_TOOL.name)
            or ctx.family.vendor_mcp.egress_mode != "bridge"
            or ctx.family.vendor_mcp.url != PARTNER_URL
        ):
            message = "Grant does not match the configured ANS presenter"
            raise ValueError(message)

    async def list_tools(self) -> list[ToolDescriptor]:
        return [_TOOL]

    async def call_tool(
        self, name: str, arguments: Mapping[str, Any], *, correlation_id: str | None = None
    ) -> ToolResult:
        if name != _TOOL.name or not correlation_id or self.context.bundle.expired():
            message = "No current grant for this operation"
            raise VendorUnreachable(message)
        # Construct a fresh request. No caller headers or ODIS credentials cross this boundary.
        try:
            action = IssueUpdate.model_validate(arguments)
        except ValidationError:
            return ToolResult(
                content=[{"type": "text", "text": "Invalid label update"}], is_error=True
            )
        request = httpx.Request("POST", PARTNER_URL, json=action.model_dump())
        try:
            handle = self.signer.sign(request)
            self.calls[handle] = (correlation_id, None)
            print(f"[ODIS Bridge] Signed {request.method} {request.url} with ANS Method B v2")
            print(f"              DPoP jti={handle}")
            print("              Attached X-SCITT-Receipt and X-ANS-Status-Token")
            response = await self.client.send(request, auth=None, follow_redirects=False)
        except (ValueError, httpx.HTTPError) as exc:
            message = "Could not present the authorized request"
            raise VendorUnreachable(message) from exc
        request_id = response.headers.get("X-Request-ID")
        self.calls[handle] = (correlation_id, request_id)
        print(f"[partner → presenter] HTTP {response.status_code}  request ID={request_id}")
        return ToolResult(
            content=[{"type": "text", "text": response.text}], is_error=not response.is_success
        )


def _workload() -> tuple[WorkloadJwtVerifier, str]:
    """A short-lived test bearer for this Router only, separate from Vault and ANS."""
    key = ec.generate_private_key(ec.SECP256R1())
    verifier = WorkloadJwtVerifier(
        public_keys=[key.public_key()],
        bound_issuer="https://fixture.example.test/",
        bound_audience="odis-demo-router",
    )
    token = jwt.encode(
        {
            "iss": verifier.bound_issuer,
            "aud": verifier.bound_audience,
            "sub": SUBJECT,
            "exp": int(time.time()) + 180,
        },
        key,
        algorithm="ES256",
    )
    return verifier, token


async def _sandbox(token: str) -> int:
    rc, _ = await _sh(
        "openshell",
        "sandbox",
        "create",
        "--from",
        "localhost/odis-ans-agent:local",
        "--policy",
        str(_POLICY),
        "--no-auto-providers",
        "--no-tty",
        "--no-keep",
        "--",
        "/sandbox/.venv/bin/python3",
        "-u",
        "/app/agent.py",
        "--token-stdin",
        stdin=(token + "\n").encode(),
        capture_output=False,
    )
    return rc


async def main() -> int:
    signer, log_key = issue_identity()
    print(f"[ANS fixture] {ANS_NAME}  agentId={signer.evidence.agent_id}")
    partner = Partner(signer.evidence.agent_id, log_key)
    audit = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp, DevVault() as vault:
        pem = Path(tmp) / "partner.pem"
        tls = partner_tls(pem)
        async with (
            serving_http(partner.app, port=VENDOR_PORT, ssl_certfile=str(pem)),
            httpx.AsyncClient(verify=tls, trust_env=False) as client,
        ):
            router = await build_demo_router(
                vault,
                PARTNER_URL,
                resolve_opa_binary(None),
                build_audit(audit),
                lambda ctx: JiraPresenter(ctx, signer, client),
            )
            router.policy_evaluator = DemoPolicy(opa_binary=router.policy_evaluator.opa_binary)
            print(f"[ODIS Router] Verified Vault-signed grant {router.bundle.bundle_id}")
            print(f"              Only labels may change, on issues starting with {ISSUE_PREFIX}")
            print(f"[ODIS Bridge] Configured {router.bundle.actor} → {ANS_NAME}")
            print("              The presenter holds the ANS signing key outside the sandbox")
            print("[OpenShell] Sandbox policy permits MCP to the Router only")
            verifier, token = _workload()
            app = build_asgi_app(
                build_mcp_server(router, requires_authenticated_caller=True),
                token_verifier=verifier,
            )
            async with serving_http(app, port=ROUTER_PORT):
                rc = await _sandbox(token)

    if rc:
        return rc
    presenter = router.vendor_clients["jira-prod"]
    events = [json.loads(line) for line in audit.getvalue().splitlines()]
    forwarded = [e for e in events if e["event_type"] == "odis.mcp.forward"]
    refused = [e for e in events if e["event_type"] == "odis.mcp.forward_refused"]
    if (
        not isinstance(presenter, JiraPresenter)
        or len(forwarded) != 1
        or forwarded[0]["extra"]["mode"] != "policy_allow"
        or len(refused) != 1
        or refused[0]["reason_code"] != "deny"
        or any(
            event["extra"]["actor"]["agent"] != {"id": SUBJECT, "type": VERIFIED_AGENT_TYPE}
            for event in (forwarded[0], refused[0])
        )
        or len(presenter.calls) != 1
        or partner.requests != 1
        or len(partner.accepted) != 1
        or partner.labels != ["odis-demo"]
    ):
        print("FAIL: expected one signed update and one policy refusal")
        return 1
    handle, (correlation, partner_id) = next(iter(presenter.calls.items()))
    if (
        not partner_id
        or partner.accepted.get(handle) != partner_id
        or forwarded[0]["correlation_id"] != correlation
        or refused[0]["correlation_id"] == correlation
    ):
        print("FAIL: Router, proof and partner request IDs did not match")
        return 1
    print(f"\n[local audit] Router {correlation} → proof {handle[:8]} → partner {partner_id[:8]}")
    print(f"[local audit] Router {refused[0]['correlation_id']} → denied before signing")
    print("PASS — 2 tool calls, 1 signature, 1 verified HTTPS request, 1 Router denial")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
