"""OpenShell → ODIS Router → ANS-signing provider adapter → local HTTPS partner."""

from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import httpx
import jwt
from ans_config import caller_identity
from ans_fixture import partner_tls
from ans_partner import PATH, IssueUpdate, Partner
from ans_sdk import ANSError
from cryptography.hazmat.primitives.asymmetric import ec
from openshell_demo import (
    ISSUE_PREFIX,
    ROUTER_PORT,
    SUBJECT,
    TRUST_ROOT_ID,
    VENDOR_PORT,
    _sh,
    build_demo_router,
)
from pydantic import ValidationError

from odis_harness.bridge.audit import SignedRequest, audit_signed_request
from odis_harness.cli.builders import build_audit, resolve_opa_binary
from odis_harness.mcp_forwarder.identity import VERIFIED_AGENT_TYPE
from odis_harness.mcp_forwarder.inbound_auth import WorkloadJwtVerifier
from odis_harness.mcp_forwarder.policy import Decision, PolicyDecision, PolicyEvaluator
from odis_harness.mcp_forwarder.reason_codes import ReasonCode
from odis_harness.mcp_forwarder.server import build_mcp_server
from odis_harness.mcp_forwarder.transports import build_asgi_app, serving_http
from odis_harness.mcp_forwarder.vendor_client import (
    PresentationRefusedError,
    ToolDescriptor,
    ToolResult,
    VendorUnreachable,
)
from odis_harness.vault.dev import DevVault

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ans_sdk import RootKeys

    from odis_harness.bridge.ans import AnsSigner
    from odis_harness.bridge.ans_registration import AnsRegistration
    from odis_harness.bundle import Family
    from odis_harness.cli.builders import VendorClientContext
    from odis_harness.contracts import AuthzRequest

_POLICY = Path(__file__).with_name("policy.yaml")
_WORKLOAD_ISSUER = "https://fixture.example.test/"
_MAX_PORT = 65535
_MAX_REQUEST_ID = 128
_AUDIT = Path("build/ans-local/audit.jsonl")
_DESTINATION = f"https://127.0.0.1:{VENDOR_PORT}{PATH}"
_TOOL = ToolDescriptor(
    name="update_issue",
    description="Update issue labels",
    input_schema=IssueUpdate.model_json_schema(),
)


@dataclass(frozen=True, kw_only=True)
class DemoPolicy(PolicyEvaluator):
    """Only the registered caller may use the grant evaluated by OPA."""

    record: AnsRegistration

    def evaluate(self, family: Family, request: AuthzRequest) -> PolicyDecision:
        actor = request.subject.get("agent")
        if not self.record.current() or actor != {
            "id": self.record.agent_id,
            "type": VERIFIED_AGENT_TYPE,
        }:
            print("[ODIS Router] DENY  caller does not match an active registration")
            return PolicyDecision(
                decision=Decision.DENY,
                obligations={},
                reason_code=ReasonCode.DENY,
                decision_id=str(uuid4()),
            )
        print(f"[ODIS Router] Verified test bearer for {self.record.agent_id}")
        decision = super().evaluate(family, request)
        if decision.decision == Decision.ALLOW:
            fields = ", ".join(decision.obligations.get("allowed_fields", []))
            print(f"[OPA] ALLOW {request.verb}  permitted fields={fields}")
        elif decision.reason_code == ReasonCode.DENY:
            print(f"[OPA] DENY {request.verb}")
        else:
            print(f"[ODIS Router] Refused {request.verb} ({decision.reason_code})")
        return decision


def _request_id(response: httpx.Response) -> str | None:
    """Only one short, printable partner ID may reach the audit log."""
    values = response.headers.get_list("X-Request-ID")
    if len(values) != 1 or not 0 < len(values[0]) <= _MAX_REQUEST_ID:
        return None
    value = values[0]
    return value if value.isascii() and value.isprintable() else None


@dataclass
class JiraPresenter:
    """Bridge-mode vendor client. Only Router-approved tool calls reach call_tool."""

    context: VendorClientContext
    record: AnsRegistration
    signer: AnsSigner
    client: httpx.AsyncClient

    def __post_init__(self) -> None:
        ctx = self.context
        binding = self.signer.binding
        entitlement = self.record.provider_entitlements.get(ctx.family_name, {})
        if (
            self.record.binding_for(binding.registry) != binding
            or ctx.bundle.actor != self.record.agent_id
            or ctx.bundle.bundle_id != self.record.policy_profile_ref
            or not ctx.bundle.expires_at
        ):
            message = "Grant or ANS identity does not match the registered agent"
            raise ValueError(message)
        if (
            _WORKLOAD_ISSUER not in self.record.approved_runtime_issuers
            or "gateway" not in self.record.permitted_delegation_modes
            or entitlement.get("endpoint_id") != ctx.family.vendor_mcp.endpoint_id
        ):
            message = "Registration does not permit this issuer, delegation mode or endpoint"
            raise ValueError(message)
        if (
            ctx.bundle.family(ctx.family_name) != ctx.family
            or ctx.family_name != "jira-prod"
            or ctx.family.default_mode != "strict"
            or not ctx.family.governs_tool(_TOOL.name)
            or ctx.family.vendor_mcp.egress_mode != "bridge"
            or not ctx.family.vendor_mcp.url.startswith("https://")
            or str(httpx.URL(ctx.family.vendor_mcp.url)) != ctx.family.vendor_mcp.url
        ):
            message = "Grant does not permit the configured Jira tool and destination"
            raise ValueError(message)

    async def list_tools(self) -> list[ToolDescriptor]:
        return [_TOOL]

    async def call_tool(
        self, name: str, arguments: Mapping[str, Any], *, correlation_id: str | None = None
    ) -> ToolResult:
        ctx = self.context
        if name != _TOOL.name or not correlation_id:
            raise PresentationRefusedError(ReasonCode.DENY)
        try:
            action = IssueUpdate.model_validate(arguments)
        except ValidationError as exc:
            raise PresentationRefusedError(ReasonCode.OBLIGATION_VIOLATION) from exc

        # The grant supplies the destination. Only validated tool arguments form the body.
        target = ctx.family.vendor_mcp
        request = httpx.Request("POST", target.url, json=action.model_dump())
        if ctx.bundle.expired():
            raise PresentationRefusedError(ReasonCode.GRANT_EXPIRED)
        if not self.record.current():
            raise PresentationRefusedError(ReasonCode.DENY)
        if ctx.delegation_active is not None and ctx.delegation_active(ctx.bundle) is not True:
            raise PresentationRefusedError(ReasonCode.DELEGATION_INACTIVE)
        try:
            handle = self.signer.sign(request)
        except (ANSError, ValueError) as exc:
            raise PresentationRefusedError(ReasonCode.PRESENTATION_FAILED) from exc

        response = None
        try:
            print(f"[ODIS Bridge] Signed POST {request.url} with ANS Method B profile 1")
            print("              Attached DPoP, X-SCITT-Receipt and X-ANS-Status-Token")
            async with asyncio.timeout(10):
                response = await self.client.send(request, follow_redirects=False, auth=None)
        except (httpx.HTTPError, TimeoutError) as exc:
            message = "No usable HTTPS response from the partner"
            raise VendorUnreachable(message) from exc
        finally:
            # A missing response leaves the outcome unknown. Never replay a signed update.
            request_id = _request_id(response) if response is not None else None
            audit_signed_request(
                ctx.audit,
                ctx.bundle,
                ctx.family_name,
                target.endpoint_id,
                SignedRequest(
                    correlation_id=correlation_id,
                    caller=self.signer.binding,
                    proof=handle,
                    http_status=response.status_code if response is not None else None,
                    partner_request_id=request_id,
                ),
            )
        print(f"[partner → presenter] HTTP {response.status_code}  request ID={request_id}")
        return ToolResult(
            content=[{"type": "text", "text": response.text}], is_error=not response.is_success
        )


def _workload() -> tuple[WorkloadJwtVerifier, str]:
    """A short-lived test bearer for this Router only, separate from Vault and ANS."""
    key = ec.generate_private_key(ec.SECP256R1())
    verifier = WorkloadJwtVerifier(
        public_keys=[key.public_key()],
        bound_issuer=_WORKLOAD_ISSUER,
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
        "--check-partner-policy",
        stdin=(token + "\n").encode(),
        capture_output=False,
    )
    return rc


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--local-tl",
        metavar="DIR",
        nargs="?",
        type=Path,
        const=Path("build/ans-local/registration"),
        help="use an existing local registration (default DIR: build/ans-local/registration)",
    )
    parser.add_argument("--tl-port", type=int, help="override the configured loopback TL port")
    args = parser.parse_args()
    if args.local_tl is None and args.tl_port is not None:
        parser.error("--tl-port requires --local-tl")
    if args.tl_port is not None and not 1 <= args.tl_port <= _MAX_PORT:
        parser.error("--tl-port must be between 1 and 65535")
    async with AsyncExitStack() as stack:
        try:
            record, signer, keys = await stack.enter_async_context(
                caller_identity(args.local_tl, tl_port=args.tl_port)
            )
        except (ANSError, ValueError, OSError, TypeError, httpx.InvalidURL) as exc:
            parser.exit(2, f"Could not load ANS caller or log evidence: {exc}\n")
        return await _run(record, signer, keys)


async def _run(record: AnsRegistration, signer: AnsSigner, keys: RootKeys) -> int:
    partner = Partner(
        keys,
        url=_DESTINATION,
        caller_id=signer.binding.registration_id,
        caller_name=signer.binding.ans_name,
    )
    active_delegations = {(TRUST_ROOT_ID, record.policy_profile_ref)}
    _AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory() as directory,
        _AUDIT.open("a+", encoding="utf-8") as audit,  # noqa: ASYNC230 - synchronous AuditSink
        DevVault() as vault,
    ):
        start = audit.seek(0, 2)
        pem = Path(directory) / "partner.pem"
        tls = partner_tls(pem)
        async with (
            serving_http(partner.app, port=VENDOR_PORT, ssl_certfile=str(pem)),
            httpx.AsyncClient(verify=tls, trust_env=False) as client,
        ):
            router = await build_demo_router(
                vault,
                _DESTINATION,
                resolve_opa_binary(None),
                build_audit(audit),
                lambda ctx: JiraPresenter(ctx, record, signer, client),
                delegation_active=lambda grant: (
                    (grant.trust_root_id, grant.bundle_id) in active_delegations
                ),
            )
            router.policy_evaluator = DemoPolicy(
                opa_binary=router.policy_evaluator.opa_binary, record=record
            )
            print(f"[ODIS Router] Verified Vault-signed grant {router.bundle.bundle_id}")
            print(f"              Only labels may change, on issues starting with {ISSUE_PREFIX}")
            print("[ODIS Bridge] The presenter holds the ANS signing key outside the sandbox")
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
        audit.seek(start)
        events = [json.loads(line) for line in audit]
    return _check_run(events, partner, record.agent_id)


def _check_run(events: list[dict[str, Any]], partner: Partner, agent_id: str) -> int:
    forwarded = [e for e in events if e["event_type"] == "odis.mcp.forward"]
    refused = [e for e in events if e["event_type"] == "odis.mcp.forward_refused"]
    signed = [e for e in events if e["event_type"] == "odis.bridge.ans_signed_request"]
    decisions = forwarded + refused
    if (
        len(refused) != 1
        or refused[0]["reason_code"] != "deny"
        or len({e["correlation_id"] for e in decisions}) != len(decisions)
        or any(
            event["extra"]["actor"]["agent"] != {"id": agent_id, "type": VERIFIED_AGENT_TYPE}
            for event in decisions
        )
        or any(e["extra"]["mode"] != "policy_allow" for e in forwarded)
        or [e["correlation_id"] for e in signed] != [e["correlation_id"] for e in forwarded]
    ):
        print(f"FAIL — Router decisions do not match the signed requests. See {_AUDIT}")
        return 1
    received = {e["extra"]["proof"]: e["extra"]["partner_request_id"] for e in signed}
    if (
        [e["extra"]["http_status"] for e in signed] != [200, 403]
        or partner.requests != len(signed)
        or len(partner.verified) != len(signed)
        or received != partner.verified
        or partner.labels != ["odis-demo"]
    ):
        print(f"FAIL — Signed requests do not match the partner outcomes. See {_AUDIT}")
        return 1
    for event in signed:
        extra = event["extra"]
        print(
            f"[local audit] Router {event['correlation_id']} → proof {extra['proof'][:19]} "
            f"→ partner {extra['partner_request_id']}  HTTP {extra['http_status']}"
        )
    print(f"[local audit] Router {refused[0]['correlation_id']} → denied before signing")
    print(f"[local audit] Events saved to {_AUDIT}")
    print("PASS — 3 tool calls, 2 signatures, 1 update, 1 Router denial, 1 partner denial")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
