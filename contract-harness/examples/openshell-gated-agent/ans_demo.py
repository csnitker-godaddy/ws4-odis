"""OpenShell → ODIS Router → ANS-signing provider adapter → local HTTPS partner."""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import httpx
import jwt
from ans_config import local_identity, registration
from ans_fixture import issue_identity, partner_sites
from ans_partner import IssueUpdate, Partner
from cryptography.hazmat.primitives.asymmetric import ec
from openshell_demo import ISSUE_PREFIX, ROUTER_PORT, SUBJECT, VENDOR_PORT, _sh, build_demo_router
from pydantic import ValidationError

from odis_harness.bridge.ans import METHOD_B_V1, METHOD_B_V2
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS
from odis_harness.bridge.audit import SignedRequest, audit_signed_request
from odis_harness.cli.builders import build_audit, resolve_opa_binary
from odis_harness.mcp_forwarder.identity import VERIFIED_AGENT_TYPE
from odis_harness.mcp_forwarder.inbound_auth import WorkloadJwtVerifier
from odis_harness.mcp_forwarder.policy import Decision, PolicyDecision, PolicyEvaluator
from odis_harness.mcp_forwarder.reason_codes import ReasonCode
from odis_harness.mcp_forwarder.server import build_mcp_server
from odis_harness.mcp_forwarder.transports import build_asgi_app, serving_http
from odis_harness.mcp_forwarder.vendor_client import ToolDescriptor, ToolResult, VendorUnreachable
from odis_harness.vault.dev import DevVault

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from ans_fixture import PartnerSite

    from odis_harness.bridge.ans import AnsSigner
    from odis_harness.bridge.ans_log import TrustedLog
    from odis_harness.bridge.ans_peer import AnsPeer
    from odis_harness.bridge.ans_registration import AnsRegistration
    from odis_harness.bundle import Bundle, Family
    from odis_harness.cli.builders import VendorClientContext
    from odis_harness.contracts import AuthzRequest

_POLICY = Path(__file__).with_name("policy.yaml")
_WORKLOAD_ISSUER = "https://fixture.example.test/"
_MAX_PORT = 65535
_MAX_REQUEST_ID = 128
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
    """The partner's request ID, only as one short printable value: it reaches audit and stdout."""
    values = response.headers.get_list("X-Request-ID")
    if len(values) != 1 or not 0 < len(values[0]) <= _MAX_REQUEST_ID:
        return None
    value = values[0]
    return value if all(" " <= char <= "~" for char in value) else None


@dataclass
class JiraPresenter:
    """Bridge-mode vendor client. Only Router-approved tool calls reach call_tool."""

    context: VendorClientContext
    record: AnsRegistration
    signer: AnsSigner
    peer: AnsPeer
    calls: dict[str, tuple[str, str | None]] = field(default_factory=dict)
    #: Trusted local delegation state. Anything but True is a withdrawal.
    delegation_active: Callable[[Bundle], bool | None] | None = None

    def _delegated(self) -> None:
        check = self.delegation_active
        if check is not None and check(self.context.bundle) is not True:
            message = "No active delegation for this operation"
            raise VendorUnreachable(message)

    def __post_init__(self) -> None:
        ctx = self.context
        binding = self.signer.evidence.binding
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
            ctx.family_name != "jira-prod"
            or ctx.family.default_mode != "strict"
            or not ctx.family.governs_tool(_TOOL.name)
            or ctx.family.vendor_mcp.egress_mode != "bridge"
            or ctx.family.vendor_mcp.url != self.peer.url
        ):
            message = "Grant does not permit the configured Jira tool and destination"
            raise ValueError(message)

    def _audit(self, signed: SignedRequest) -> None:
        ctx = self.context
        audit_signed_request(
            ctx.audit, ctx.bundle, ctx.family_name, ctx.family.vendor_mcp.endpoint_id, signed
        )

    async def list_tools(self) -> list[ToolDescriptor]:
        return [_TOOL]

    async def call_tool(
        self, name: str, arguments: Mapping[str, Any], *, correlation_id: str | None = None
    ) -> ToolResult:
        if (
            name != _TOOL.name
            or not correlation_id
            or self.context.bundle.expired()
            or not self.record.current()
        ):
            message = "No current grant for this operation"
            raise VendorUnreachable(message)
        self._delegated()
        # Construct a fresh request. No caller headers or ODIS credentials cross this boundary.
        try:
            action = IssueUpdate.model_validate(arguments)
        except ValidationError:
            return ToolResult(
                content=[{"type": "text", "text": "Invalid label update"}], is_error=True
            )
        request = httpx.Request("POST", self.peer.url, json=action.model_dump())
        signed: SignedRequest | None = None
        response: httpx.Response | None = None
        try:
            async with self.peer.connect() as (identity, send):
                print(
                    f"[ODIS Bridge] Verified partner {identity.ans_name} "
                    f"via {self.peer.logs[identity.registry].origin} on this TLS connection"
                )
                print(f"              Partner agentId={identity.registration_id}")
                if self.context.bundle.expired() or not self.record.current():
                    message = "Grant or registration expired during partner authentication"
                    raise VendorUnreachable(message)
                self._delegated()
                handle = self.signer.sign(request)
                self.calls[handle] = (correlation_id, None)
                signed = SignedRequest(
                    correlation_id=correlation_id,
                    proof_jti=handle,
                    partner=identity,
                    partner_request_id=None,
                    completed=False,
                )
                print(
                    f"[ODIS Bridge] Signed {request.method} {request.url} "
                    f"with ANS Method B v{self.signer.profile}"
                )
                print(f"              DPoP jti={handle}")
                print("              Attached X-SCITT-Receipt and X-ANS-Status-Token")
                # send() returns only a reply verified under the partner's identity.
                response = await send(request)
        except ValueError as exc:
            print("[ODIS Bridge] Refused unauthenticated or incomplete partner exchange")
            message = "Could not present the authorized request"
            raise VendorUnreachable(message) from exc
        finally:
            # Once signed, the partner may have applied it: one event, whatever happens next.
            if signed is not None:
                request_id = None if response is None else _request_id(response)
                self.calls[signed.proof_jti] = (correlation_id, request_id)
                self._audit(
                    replace(
                        signed, partner_request_id=request_id, completed=response is not None
                    )
                )
        request_id = _request_id(response)
        shown = "none usable" if request_id is None else request_id
        print(f"[partner → presenter] HTTP {response.status_code}  request ID={shown}")
        return ToolResult(
            content=[{"type": "text", "text": response.text}], is_error=not response.is_success
        )


def presenter_factory(
    record: AnsRegistration,
    signer: AnsSigner,
    peer: AnsPeer,
    delegation_active: Callable[[Bundle], bool] | None = None,
) -> Callable[[VendorClientContext], JiraPresenter]:
    """Give the presenter the check the Router's wiring holds, so both read one source."""
    return lambda ctx: JiraPresenter(ctx, record, signer, peer, delegation_active=delegation_active)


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
    parser.add_argument(
        "--profile",
        choices=(METHOD_B_V1, METHOD_B_V2),
        type=int,
        help="override the configured Method B revision for this run",
    )
    parser.add_argument(
        "--partner", nargs="+", help="configured partners to exercise in order (default: first)"
    )
    parser.add_argument(
        "--partner-tl",
        type=Path,
        metavar="DIR",
        help="use existing partner registrations, logs and loopback HTTPS server material",
    )
    args = parser.parse_args()
    if args.local_tl is None and (args.tl_port is not None or args.profile is not None):
        parser.error("--tl-port and --profile require --local-tl")
    if args.tl_port is not None and not 1 <= args.tl_port <= _MAX_PORT:
        parser.error("--tl-port must be between 1 and 65535")
    async with AsyncExitStack() as stack:
        try:
            if args.local_tl is None:
                print("[ANS fixture] Generated caller key, status token and one-entry log")
                record = registration()
                signer, caller_log = await issue_identity(record.binding_for("local"))
            else:
                record, signer, caller_log = await stack.enter_async_context(
                    local_identity(args.local_tl, tl_port=args.tl_port, profile=args.profile)
                )
            sites = await partner_sites(stack, args.partner_tl, args.partner)
        except httpx.HTTPStatusError as exc:
            parser.exit(
                2, f"TL returned HTTP {exc.response.status_code} for {exc.request.url.path}\n"
            )
        except httpx.HTTPError as exc:
            parser.exit(2, f"Could not read the configured TL: {exc}\n")
        except (*EVIDENCE_ERRORS, OSError) as exc:
            reason = str(exc) or type(exc).__name__
            parser.exit(2, f"Invalid ANS configuration or log evidence: {reason}\n")
        binding = signer.evidence.binding
        print(f"[ODIS registration] {record.agent_id} → {binding.ans_name}")
        print(f"[ANS caller] TL={caller_log.origin}  agentId={binding.registration_id}")
        for site in sites:
            rc = await _run(record, signer, caller_log, site)
            if rc:
                return rc
    return 0


async def _run(
    record: AnsRegistration,
    signer: AnsSigner,
    caller_log: TrustedLog,
    site: PartnerSite,
    delegation_active: Callable[[Bundle], bool] | None = None,
) -> int:
    print(f"[ODIS destination] {site.peer.url}")
    partner = Partner(
        signer.evidence.binding,
        caller_log,
        url=site.peer.url,
        headers=site.headers,
        profile=signer.profile,
    )
    audit = io.StringIO()
    with DevVault() as vault:
        async with serving_http(partner.app, port=VENDOR_PORT, ssl_certfile=str(site.pem)):
            router = await build_demo_router(
                vault,
                site.peer.url,
                resolve_opa_binary(None),
                build_audit(audit),
                presenter_factory(record, signer, site.peer, delegation_active),
                delegation_active=delegation_active,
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
            event["extra"]["actor"]["agent"] != {"id": record.agent_id, "type": VERIFIED_AGENT_TYPE}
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
    print("PASS — 2 tool calls, 1 signature, 1 mutually verified HTTPS update, 1 Router denial")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
