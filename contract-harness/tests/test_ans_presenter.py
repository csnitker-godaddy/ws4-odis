"""The OpenShell example's ANS boundary, with a local in-memory HTTPS transport."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from ans_demo import DemoPolicy, JiraPresenter
from ans_fixture import issue_identity
from ans_partner import PARTNER_URL, Partner
from cryptography.hazmat.primitives.asymmetric import ec
from openshell_demo import SUBJECT

from odis_harness.bridge.ans import AnsSigner
from odis_harness.cli.builders import VendorClientContext
from odis_harness.mcp_forwarder.router import McpRefusal
from odis_harness.mcp_forwarder.vendor_client import TRACE_HEADER_NAME, VendorUnreachable
from tests import factories

pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_ACTION = {"issue_key": "APF-123", "fields": {"labels": ["one"]}}


def _context():
    family = factories.family(url=PARTNER_URL)
    expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    return VendorClientContext(
        family_name="jira-prod",
        family=family,
        bundle=replace(factories.bundle(family), actor=SUBJECT, expires_at=expires),
        audit=factories.CapturingAuditSink(),
    )


def test_proof_binds_the_wire_body_identity_and_status():
    signer, _ = issue_identity()
    request = httpx.Request("POST", "https://Partner.Example:443/%2F", json=_ACTION)
    handle = signer.sign(request)
    proof = jwt.decode_complete(
        request.headers["dpop"], signer.key.public_key(), algorithms=["ES256"]
    )
    header, claims = proof["header"], proof["payload"]
    assert set(header) == {"alg", "typ", "jwk", "x5c"}
    assert set(header["jwk"]) == {"kty", "crv", "x", "y"}
    assert claims["htm"] == "POST"
    assert claims["htu"] == "https://partner.example/%2F"
    assert claims["ans_profile"] == 2
    assert claims["ans_agent_id"] == str(signer.evidence.agent_id)
    assert claims["jti"] == handle
    assert "ath" not in claims
    status = base64.b64decode(request.headers["x-ans-status-token"], validate=True)
    assert status == signer.evidence.status
    for claim, raw in (("ans_content_digest", request.content), ("ans_status_digest", status)):
        assert claims[claim] == base64.urlsafe_b64encode(
            hashlib.sha256(raw).digest()
        ).decode().rstrip("=")
    with pytest.raises(ValueError, match="unsigned"):
        signer.sign(request)


def test_signer_rejects_mismatched_key_and_expired_evidence():
    signer, _ = issue_identity()
    with pytest.raises(ValueError, match="matching"):
        AnsSigner(evidence=signer.evidence, key=ec.generate_private_key(ec.SECP256R1()))
    expired = replace(signer, evidence=replace(signer.evidence, expires_at=0))
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    with pytest.raises(ValueError, match="validity"):
        expired.sign(request)
    assert "dpop" not in request.headers


@pytest.mark.parametrize("artifact", ["receipt", "status"])
async def test_partner_verifies_the_log_signatures_on_the_request(artifact):
    signer, log = issue_identity()
    partner = Partner(signer.evidence.agent_id, log)
    raw = getattr(signer.evidence, artifact)
    altered = raw[:-1] + bytes([raw[-1] ^ 1])
    # The proof still covers the transmitted token, isolating the log signature check.
    bad = replace(signer, evidence=replace(signer.evidence, **{artifact: altered}))
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    bad.sign(request)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        assert (await client.send(request)).status_code == 401
    assert not partner.seen


@pytest.mark.parametrize("mismatch", ["log", "registration", "certificate"])
async def test_partner_requires_the_expected_registration_and_its_authorized_key(mismatch):
    signer, log = issue_identity()
    other, other_log = issue_identity()
    registration = signer.evidence.agent_id
    if mismatch == "log":
        log = other_log
    elif mismatch == "registration":
        registration = other.evidence.agent_id
    else:
        evidence = replace(signer.evidence, certificate=other.evidence.certificate)
        signer = AnsSigner(key=other.key, evidence=evidence)
    partner = Partner(registration, log)
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    signer.sign(request)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        assert (await client.send(request)).status_code == 401
    assert not partner.accepted
    assert not partner.labels


async def test_altered_requests_do_not_consume_proof_and_replay_is_refused():
    signer, log = issue_identity()
    partner = Partner(signer.evidence.agent_id, log)
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    handle = signer.sign(request)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        bad_body = httpx.Request(
            "POST", PARTNER_URL, content=request.content + b" ", headers=request.headers
        )
        assert (await client.send(bad_body)).status_code == 401
        for header in ("dpop", "x-scitt-receipt", "x-ans-status-token"):
            altered = httpx.Request("POST", PARTNER_URL, json=_ACTION, headers=request.headers)
            altered.headers[header] = "invalid"
            assert (await client.send(altered)).status_code == 401
        assert not partner.seen
        pair = await asyncio.gather(client.send(request), client.send(request))
        assert sorted(r.status_code for r in pair) == [200, 401]
    assert set(partner.accepted) == {handle}


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("ans_agent_id", "c6099048-63b0-4031-b007-40b6c695d1ca"),
        ("ans_status_digest", "other"),
        ("ans_profile", 1),
        ("htu", "https://other.example/update_issue"),
        ("iat", 0),
    ],
)
async def test_partner_rejects_a_valid_signature_with_incorrect_binding(claim, value):
    signer, log = issue_identity()
    partner = Partner(signer.evidence.agent_id, log)
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    signer.sign(request)
    proof = jwt.decode_complete(
        request.headers["dpop"], signer.key.public_key(), algorithms=["ES256"]
    )
    request.headers["DPoP"] = jwt.encode(
        {**proof["payload"], claim: value}, signer.key, algorithm="ES256", headers=proof["header"]
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        assert (await client.send(request)).status_code == 401
    assert not partner.seen


async def test_presenter_checks_grant_target_and_never_follows_redirects():
    signer, _ = issue_identity()
    ctx = _context()
    sent = []

    def redirect(request):
        sent.append(request)
        return httpx.Response(307, headers={"Location": "https://other.example/"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(redirect), follow_redirects=True
    ) as client:
        for wrong in (
            replace(ctx, family=factories.family(url="https://other.example/")),
            replace(ctx, bundle=replace(ctx.bundle, actor="another-agent")),
            replace(ctx, family=factories.family(url=PARTNER_URL, default_mode="permissive")),
        ):
            with pytest.raises(ValueError, match="Grant"):
                JiraPresenter(wrong, signer, client)
        adapter = JiraPresenter(ctx, signer, client)
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("other_tool", _ACTION, correlation_id="private")
        malformed = await adapter.call_tool(
            "update_issue", {**_ACTION, "fields": {}}, correlation_id="private"
        )
        assert malformed.is_error
        assert not adapter.calls
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    assert result.is_error
    assert [str(r.url) for r in sent] == [PARTNER_URL]
    assert "authorization" not in sent[0].headers
    assert TRACE_HEADER_NAME not in sent[0].headers
    assert json.loads(sent[0].content) == _ACTION
    assert list(adapter.calls.values()) == [("private", None)]


@pytest.mark.requires_opa
async def test_only_router_approved_updates_are_signed(opa_binary, capsys):
    signer, log = issue_identity()
    partner = Partner(signer.evidence.agent_id, log)
    ctx = _context()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        adapter = JiraPresenter(ctx, signer, client)
        router = factories.router(
            ctx.bundle,
            opa_binary=opa_binary,
            vendor=adapter,
            audit=ctx.audit,
            policy_evaluator=DemoPolicy(opa_binary=opa_binary),
        )
        await adapter.list_tools()
        for args, reason in (
            ({**_ACTION, "issue_key": "OTHER-1"}, "deny"),
            ({**_ACTION, "fields": {"summary": "no"}}, "obligation_violation"),
            ({**_ACTION, "url": "https://other.example/"}, "obligation_violation"),
        ):
            with pytest.raises(McpRefusal, match=reason):
                await router.forward("jira-prod", ctx.family, "update_issue", args)
        assert not adapter.calls
        assert not partner.seen
        assert partner.requests == 0
        denied_output = capsys.readouterr().out
        assert "[OPA] DENY" in denied_output
        assert "Signed POST" not in denied_output
        allowed = await router.forward("jira-prod", ctx.family, "update_issue", _ACTION)
        assert not allowed.is_error
        assert partner.labels == ["one"]
        handle, request_id = next(iter(partner.accepted.items()))
        assert adapter.calls == {handle: (ctx.audit.events[-1].correlation_id, request_id)}
        trace = capsys.readouterr().out
        assert trace.index("[OPA] ALLOW") < trace.index("Signed POST") < trace.index("[partner]")
        assert f"DPoP jti={handle}" in trace
        assert f"HTTP 200  request ID={request_id}" in trace
        assert base64.b64encode(signer.evidence.status).decode() not in trace
        assert base64.b64encode(signer.evidence.receipt).decode() not in trace
        other = await router.forward(
            "jira-prod", ctx.family, "update_issue", {**_ACTION, "issue_key": "APF-222"}
        )
        assert other.is_error  # The partner grants only APF-123.
        assert partner.requests == 2
        assert len(adapter.calls) == len(partner.seen) == 2
        assert len(partner.accepted) == 1
