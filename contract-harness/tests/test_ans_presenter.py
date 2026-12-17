"""The OpenShell example's ANS boundary, including loopback HTTPS."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import ans_fixture
import httpx
import jwt
import pytest
from ans_config import TrustConfig, registration
from ans_demo import DemoPolicy, JiraPresenter, presenter_factory
from ans_fixture import generate, issue_identity, partner_fixtures, partner_sites
from ans_partner import PATH, Partner
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from openshell_demo import SUBJECT
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route
from structlog.testing import capture_logs

from odis_harness.bridge import ans_log, ans_peer
from odis_harness.bridge.ans import AnsSigner, evidence_headers, read_evidence
from odis_harness.bridge.ans_log import TrustedLog
from odis_harness.bridge.ans_peer import doh_txt
from odis_harness.bridge.ans_status import AnsIdentity
from odis_harness.cli.builders import RouterWiring, VendorClientContext, build_router_from_bundle
from odis_harness.mcp_forwarder.identity import CallerIdentity
from odis_harness.mcp_forwarder.router import McpRefusal
from odis_harness.mcp_forwarder.transports import free_loopback_port, serving_http
from odis_harness.mcp_forwarder.vendor_client import TRACE_HEADER_NAME, VendorUnreachable
from tests import factories

pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_EAST = partner_fixtures()["east"]
PARTNER_URL = _EAST.url
_RECORD = registration()
_BINDING = _RECORD.binding_for("local")
_CALLER = CallerIdentity.verified(SUBJECT)
_ACTION = {"issue_key": "APF-123", "fields": {"labels": ["one"]}}


@pytest.fixture
async def site():
    async with AsyncExitStack() as stack:
        [partner] = await partner_sites(stack, None, ["east"])
        url = httpx.URL(partner.peer.url).copy_with(port=free_loopback_port())
        yield replace(partner, peer=replace(partner.peer, url=str(url)))


def _context(url=PARTNER_URL):
    family = factories.family(url=url)
    expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    return VendorClientContext(
        family_name="jira-prod",
        family=family,
        bundle=replace(
            factories.bundle(family),
            actor=SUBJECT,
            expires_at=expires,
            bundle_id=_RECORD.policy_profile_ref,
        ),
        audit=factories.CapturingAuditSink(),
    )


async def test_proof_binds_the_wire_body_identity_and_status():
    signer, _ = await issue_identity(_BINDING)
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
    assert claims["ans_agent_id"] == str(_BINDING.registration_id)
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


async def test_signer_rejects_mismatched_key_and_expired_evidence():
    signer, _ = await issue_identity(_BINDING)
    with pytest.raises(ValueError, match="matching"):
        AnsSigner(evidence=signer.evidence, key=ec.generate_private_key(ec.SECP256R1()))
    expired = replace(signer, evidence=replace(signer.evidence, expires_at=0))
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    with pytest.raises(ValueError, match="validity"):
        expired.sign(request)
    assert "dpop" not in request.headers


@pytest.mark.parametrize("artifact", ["receipt", "status"])
async def test_partner_verifies_the_log_signatures_on_the_request(artifact):
    signer, log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, log, url=PARTNER_URL, headers={})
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
    signer, log = await issue_identity(_BINDING)
    other, other_log = await issue_identity(_BINDING)
    expected = _BINDING
    if mismatch == "log":
        log = other_log
    elif mismatch == "registration":
        expected = _BINDING.model_copy(update={"registration_id": uuid4()})
    else:
        evidence = replace(signer.evidence, certificate=other.evidence.certificate)
        signer = AnsSigner(key=other.key, evidence=evidence)
    partner = Partner(expected, log, url=PARTNER_URL, headers={})
    request = httpx.Request("POST", PARTNER_URL, json=_ACTION)
    signer.sign(request)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        assert (await client.send(request)).status_code == 401
    assert not partner.accepted
    assert not partner.labels


async def test_altered_requests_do_not_consume_proof_and_replay_is_refused():
    signer, log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, log, url=PARTNER_URL, headers={})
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
    signer, log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, log, url=PARTNER_URL, headers={})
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


@pytest.mark.parametrize(
    "changes",
    [
        {"agent_id": "spiffe://example.org/agent/other"},
        {"bindings": (_BINDING.model_copy(update={"registration_id": uuid4()}),)},
        {"policy_profile_ref": "other-policy"},
        {"approved_runtime_issuers": ("https://other.example/",)},
        {"permitted_delegation_modes": ()},
        {"provider_entitlements": {"jira-prod": {"endpoint_id": "other-endpoint"}}},
    ],
)
async def test_grant_and_signer_must_belong_to_the_same_registration(changes, site):
    signer, _ = await issue_identity(_BINDING)
    with pytest.raises(ValueError, match=r"Grant|Registration"):
        JiraPresenter(
            _context(site.peer.url), _RECORD.model_copy(update=changes), signer, site.peer
        )


async def test_registration_expiry_after_approval_prevents_signing(monkeypatch, site):
    signer, _ = await issue_identity(_BINDING)
    adapter = JiraPresenter(_context(site.peer.url), _RECORD, signer, site.peer)
    monkeypatch.setattr(type(_RECORD), "current", lambda self: False)
    with pytest.raises(VendorUnreachable):
        await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    assert not adapter.calls


async def test_presenter_checks_grant_target_and_never_follows_redirects(site):
    signer, _ = await issue_identity(_BINDING)
    ctx = _context(site.peer.url)
    sent = []

    async def redirect(request):
        sent.append((request, await request.body()))
        if request.method == "HEAD":
            return Response(headers=site.headers)
        return Response(
            status_code=307, headers={**site.headers, "Location": "https://other.example/"}
        )

    app = Starlette(routes=[Route(PATH, redirect, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        for wrong in (
            replace(ctx, family=factories.family(url="https://other.example/")),
            replace(ctx, bundle=replace(ctx.bundle, actor="another-agent")),
            replace(ctx, family=factories.family(url=site.peer.url, default_mode="permissive")),
        ):
            with pytest.raises(ValueError, match="Grant"):
                JiraPresenter(wrong, _RECORD, signer, site.peer)
        adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("other_tool", _ACTION, correlation_id="private")
        malformed = await adapter.call_tool(
            "update_issue", {**_ACTION, "fields": {}}, correlation_id="private"
        )
        assert malformed.is_error
        assert not adapter.calls
        assert not sent
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    assert result.is_error
    (head, empty), (post, body) = sent
    assert head.method == "HEAD"
    assert not empty
    assert set(head.headers) == {"host"}
    assert head.client == post.client
    assert str(head.url) == str(post.url) == site.peer.url
    assert "authorization" not in post.headers
    assert TRACE_HEADER_NAME not in post.headers
    assert json.loads(body) == _ACTION
    assert list(adapter.calls.values()) == [("private", None)]


@pytest.mark.requires_opa
async def test_only_router_approved_updates_are_signed(opa_binary, capsys, site):
    signer, log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)
    async with serving_http(
        partner.app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)
    ):
        adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
        router = factories.router(
            ctx.bundle,
            opa_binary=opa_binary,
            vendor=adapter,
            audit=ctx.audit,
            policy_evaluator=DemoPolicy(opa_binary=opa_binary, record=_RECORD),
        )
        await adapter.list_tools()
        for caller in (
            None,
            CallerIdentity(agent_id=SUBJECT),
            CallerIdentity.verified("spiffe://example.org/agent/other"),
        ):
            with pytest.raises(McpRefusal, match="deny"):
                await router.forward(
                    "jira-prod", ctx.family, "update_issue", _ACTION, caller=caller
                )
        for args, reason in (
            ({**_ACTION, "issue_key": "OTHER-1"}, "deny"),
            ({**_ACTION, "fields": {"summary": "no"}}, "obligation_violation"),
            ({**_ACTION, "url": "https://other.example/"}, "obligation_violation"),
        ):
            with pytest.raises(McpRefusal, match=reason):
                await router.forward("jira-prod", ctx.family, "update_issue", args, caller=_CALLER)
        assert not adapter.calls
        assert not partner.seen
        assert partner.requests == 0
        denied_output = capsys.readouterr().out
        assert "[OPA] DENY" in denied_output
        assert "Signed POST" not in denied_output
        allowed = await router.forward(
            "jira-prod", ctx.family, "update_issue", _ACTION, caller=_CALLER
        )
        assert not allowed.is_error
        assert partner.labels == ["one"]
        handle, request_id = next(iter(partner.accepted.items()))
        assert adapter.calls == {handle: (ctx.audit.events[-1].correlation_id, request_id)}
        trace = capsys.readouterr().out
        assert (
            trace.index("[OPA] ALLOW")
            < trace.index("Verified partner")
            < trace.index("Signed POST")
            < trace.index("[partner]")
        )
        assert f"DPoP jti={handle}" in trace
        assert f"HTTP 200  request ID={request_id}" in trace
        assert base64.b64encode(signer.evidence.status).decode() not in trace
        assert base64.b64encode(signer.evidence.receipt).decode() not in trace
        other = await router.forward(
            "jira-prod",
            ctx.family,
            "update_issue",
            {**_ACTION, "issue_key": "APF-222"},
            caller=_CALLER,
        )
        assert other.is_error  # The partner grants only APF-123.
        assert partner.requests == 2
        assert len(adapter.calls) == len(partner.seen) == 2
        assert len(partner.accepted) == 1


async def test_same_caller_can_reach_two_independent_logs(capsys):
    signer, caller_log = await issue_identity(_BINDING)
    async with AsyncExitStack() as stack:
        east, west = await partner_sites(stack, None, ["east", "west"])
        assert east.peer.logs is west.peer.logs
        assert east.peer.expected is west.peer.expected is None
        for name, site in (("east", east), ("west", west)):
            port = free_loopback_port()
            url = str(httpx.URL(site.peer.url).copy_with(port=port))
            partner = Partner(_BINDING, caller_log, url=url, headers=site.headers)
            adapter = JiraPresenter(_context(url), _RECORD, signer, replace(site.peer, url=url))
            async with serving_http(partner.app, port=port, ssl_certfile=str(site.pem)):
                result = await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
            assert not result.is_error
            assert partner.labels == ["one"]
            assert partner.accepted.keys() == adapter.calls.keys()
            identity = partner_fixtures()[name].binding
            trace = capsys.readouterr().out
            assert f"Verified partner {identity.ans_name} via tl.{name}.example.test" in trace
            assert f"Partner agentId={identity.registration_id}" in trace


@pytest.mark.parametrize(
    "problem", ["id", "name", "log", "untrusted", "hostname", "leaf", "missing", "invalid"]
)
async def test_failed_partner_identity_never_receives_proof_or_body(site, tmp_path, problem):
    signer, caller_log = await issue_identity(_BINDING)
    peer = site.peer
    pem = site.pem
    binding = _EAST.binding
    headers = site.headers.copy()
    if problem == "id":
        peer = replace(peer, expected=binding.model_copy(update={"registration_id": uuid4()}))
    elif problem == "name":
        peer = replace(peer, expected=binding.model_copy(update={"ans_name": "ans://other.test"}))
    elif problem == "log":
        peer = replace(peer, expected=binding.model_copy(update={"registry": "west-log"}))
    elif problem == "untrusted":
        peer = replace(peer, logs={"west-log": peer.logs["west-log"]})
    elif problem == "hostname":
        peer = replace(peer, url=peer.url.replace("jira.east", "jira.west"))
    elif problem == "leaf":
        # This leaf is trusted for the right DNS name, but absent from validServerCerts.
        pem = tmp_path / "other.pem"
        peer = replace(peer, tls=generate(binding).partner_tls(pem))
    elif problem == "missing":
        headers.pop("X-SCITT-Receipt")
    elif problem == "invalid":
        headers["X-ANS-Status-Token"] = "invalid"
    partner = Partner(_BINDING, caller_log, url=peer.url, headers=headers)
    adapter = JiraPresenter(_context(peer.url), _RECORD, signer, peer)
    async with serving_http(partner.app, port=httpx.URL(peer.url).port, ssl_certfile=str(pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    assert not adapter.calls
    assert not partner.requests
    assert not partner.labels


async def test_registration_host_and_server_certificate_are_independent_checks(site):
    peer = site.peer
    receipt, token = read_evidence(httpx.Headers(site.headers))
    leaf = x509.load_pem_x509_certificate(site.pem.read_bytes())
    log = TrustedLog.for_receipt(peer.logs, receipt)
    with pytest.raises(ValueError, match="host"):
        await log.verify_server(receipt=receipt, token=token, certificate=leaf, host="other.test")
    with pytest.raises(ValueError, match="certificate"):
        await log.verify_snapshot(
            binding=_EAST.binding, receipt=receipt, token=token, certificate=leaf
        )


@pytest.mark.parametrize("problem", ["close", "redirect", "duplicate", "oversize", "post"])
async def test_peer_evidence_must_be_present_on_the_same_connection(site, problem):
    signer, _ = await issue_identity(_BINDING)
    adapter = JiraPresenter(_context(site.peer.url), _RECORD, signer, site.peer)
    seen = []

    async def reply(request):
        seen.append(request.method)
        if request.method == "POST":
            return Response("unverified", headers={"X-Request-ID": "untrusted"})
        response = Response(headers=site.headers)
        if problem == "close":
            response.headers["Connection"] = "close"
        elif problem == "redirect":
            response.status_code = 302
            response.headers["Location"] = "https://other.test"
        elif problem == "duplicate":
            response.headers.append("X-SCITT-Receipt", site.headers["X-SCITT-Receipt"])
        elif problem == "oversize":
            response.headers["X-ANS-Status-Token"] = "A" * 8193
        return response

    app = Starlette(routes=[Route(PATH, reply, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    if problem == "post":
        assert seen == ["HEAD", "POST"]
        assert list(adapter.calls.values()) == [("private", None)]
    else:
        assert seen == ["HEAD"]
        assert not adapter.calls


def test_partner_pin_cannot_add_a_trusted_log(tmp_path):
    config = TrustConfig.load().model_dump(mode="json")
    config["pins"][PARTNER_URL] = _EAST.binding.model_dump(mode="json")
    config["pins"][PARTNER_URL]["registry"] = "unconfigured"
    (tmp_path / "ans-trust.json").write_text(json.dumps(config))
    with pytest.raises(ValueError, match="Untrusted partner registry"):
        TrustConfig.load(tmp_path)


async def test_registration_pin_applies_only_to_its_authorized_url(tmp_path, site):
    url = site.peer.url
    config = TrustConfig.load().model_dump(mode="json")
    config["pins"][url] = _EAST.binding.model_dump(mode="json")
    (tmp_path / "ans-trust.json").write_text(json.dumps(config))
    trust = TrustConfig.load(tmp_path)
    pinned = trust.peer(url, site.peer.logs)
    assert pinned.expected == _EAST.binding
    assert trust.peer(url + "/other", site.peer.logs).expected is None
    peer = replace(pinned, network=site.peer.network, tls=site.peer.tls)
    signer, log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, log, url=url, headers=site.headers)
    async with serving_http(partner.app, port=httpx.URL(url).port, ssl_certfile=str(site.pem)):
        adapter = JiraPresenter(_context(url), _RECORD, signer, peer)
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
        assert not result.is_error
        assert partner.accepted.keys() == adapter.calls.keys()


async def test_response_must_keep_the_identity_verified_before_signing(site, monkeypatch, tmp_path):
    # Two trusted logs independently attest the same HTTPS server and name.
    leaf = x509.load_pem_x509_certificate(site.pem.read_bytes())
    other = _EAST.binding.model_copy(update={"registry": "west-log", "registration_id": uuid4()})
    registry = TrustConfig.load().registries[other.registry]
    with monkeypatch.context() as patch:
        patch.setattr(ans_fixture, "_certificate", lambda _: (None, leaf))
        fixture = generate(other, registry.origin)
    path = f"/v1/agents/{other.registration_id}"
    receipt = fixture.responses[f"{path}/receipt"]
    token = fixture.responses[f"{path}/status-token"]
    url = httpx.URL(site.peer.url)
    seen = []

    async def reply(request):
        seen.append(request.method)
        if request.method == "HEAD":
            return Response(headers=site.headers)
        return Response("changed identity", headers=evidence_headers(receipt, token))

    app = Starlette(routes=[Route(PATH, reply, methods=["HEAD", "POST"])])
    signer, _ = await issue_identity(_BINDING)
    async with (
        registry.open(other.registry, tmp_path, transport=fixture.transport()) as west,
        serving_http(app, port=url.port, ssl_certfile=str(site.pem)),
    ):
        peer = replace(site.peer, logs={**site.peer.logs, other.registry: west})
        verified = await west.verify_server(
            certificate=leaf, receipt=receipt, token=token, host=url.host
        )
        assert verified == other
        adapter = JiraPresenter(_context(str(url)), _RECORD, signer, peer)
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="private")
    assert seen == ["HEAD", "POST"]
    assert list(adapter.calls.values()) == [("private", None)]


async def test_approval_is_rechecked_after_partner_authentication(monkeypatch, site):
    signer, _ = await issue_identity(_BINDING)
    adapter = JiraPresenter(_context(site.peer.url), _RECORD, signer, site.peer)
    seen = []

    async def expire(request):
        seen.append(request.method)
        monkeypatch.setattr(type(_RECORD), "current", lambda self: False)
        return Response(headers=site.headers)

    app = Starlette(routes=[Route(PATH, expire, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable, match="expired"):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
    assert seen == ["HEAD"]
    assert not adapter.calls


@pytest.mark.parametrize("answer", [False, None])
async def test_withdrawn_delegation_reaches_neither_the_partner_nor_the_signer(site, answer):
    signer, _ = await issue_identity(_BINDING)
    adapter = JiraPresenter(
        _context(site.peer.url), _RECORD, signer, site.peer, delegation_active=lambda _: answer
    )
    seen = []

    async def record(request):
        seen.append(request.method)
        return Response(headers=site.headers)

    app = Starlette(routes=[Route(PATH, record, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable, match="delegation"):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
    assert seen == []
    assert not adapter.calls


async def test_delegation_withdrawn_during_partner_authentication_is_not_signed_for(site):
    signer, _ = await issue_identity(_BINDING)
    active = [True]
    adapter = JiraPresenter(
        _context(site.peer.url), _RECORD, signer, site.peer, delegation_active=lambda _: active[0]
    )
    seen = []

    async def withdraw(request):
        seen.append(request.method)
        active[0] = False
        return Response(headers=site.headers)

    app = Starlette(routes=[Route(PATH, withdraw, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable, match="delegation"):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
    assert seen == ["HEAD"]
    assert not adapter.calls


_BADGE = (
    "v=ans-badge1; version=v1.0.0; "
    f"url=https://tl.east.example.test/v1/agents/{_EAST.binding.registration_id}"
)


def _resolver(*records):
    asked = []

    async def resolve(name):
        asked.append(name)
        return records

    return asked, resolve


async def _badge_call(site, peer, headers=None, pem=None):
    """Run one approved call against a partner that serves the given evidence headers."""
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=peer.url, headers=headers or {})
    adapter = JiraPresenter(_context(peer.url), _RECORD, signer, peer)
    certfile = str(pem or site.pem)
    async with serving_http(partner.app, port=httpx.URL(peer.url).port, ssl_certfile=certfile):
        try:
            result = await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
        except VendorUnreachable:
            result = None
    return result, adapter, partner


@pytest.mark.parametrize(
    "records",
    [
        [_BADGE],
        ["v=other1; url=https://tl.east.example.test/", _BADGE.replace(" ", "")],
        [_BADGE.replace("tl.east", "tl.west"), _BADGE],
    ],
)
async def test_partner_without_evidence_headers_is_verified_from_its_badge(site, records):
    asked, resolve = _resolver(*records)
    result, adapter, partner = await _badge_call(site, replace(site.peer, resolve_txt=resolve))
    assert result is not None
    assert not result.is_error
    assert asked == ["_ans-badge.jira.east.example.test"]
    assert partner.accepted.keys() == adapter.calls.keys()
    assert [request_id for _, request_id in adapter.calls.values()] == list(
        partner.accepted.values()
    )


@pytest.mark.parametrize(
    "records",
    [
        [],
        [_BADGE.replace("v=ans-badge1", "v=ans-badge2")],
        [_BADGE.partition("; url=")[0]],
        [_BADGE.replace("version=v1.0.0", "version=")],
        [_BADGE.replace("version=v1.0.0", "version=v2.0.0")],
        [_BADGE.replace("version=v1.0.0; ", "")],
        [_BADGE.replace(str(_EAST.binding.registration_id), str(uuid4()))],
        [_BADGE.replace("/v1/agents/", "/v1/agents/x/")],
    ],
)
async def test_partner_without_headers_or_a_valid_badge_is_refused(site, records):
    _, resolve = _resolver(*records)
    result, adapter, partner = await _badge_call(site, replace(site.peer, resolve_txt=resolve))
    assert result is None
    assert not adapter.calls
    assert not partner.requests
    assert not partner.labels


@pytest.mark.parametrize(
    "host", ["tl.evil.test", "tl.east.example.test:8443", "tl.east.example.test.evil.test"]
)
async def test_badge_on_an_untrusted_log_is_refused_before_any_fetch(site, monkeypatch, host):
    fetched = []
    original = TrustedLog.get

    async def get(self, path):
        # Only the partner's configured logs; the caller's own log is a separate fixture.
        if any(self is log for log in site.peer.logs.values()):
            fetched.append(path)
        return await original(self, path)

    monkeypatch.setattr(TrustedLog, "get", get)
    _, resolve = _resolver(_BADGE.replace("tl.east.example.test", host))
    result, adapter, partner = await _badge_call(site, replace(site.peer, resolve_txt=resolve))
    assert result is None
    assert fetched == []
    assert not adapter.calls
    assert not partner.requests


async def test_badge_evidence_must_carry_the_registration_id_it_was_fetched_for(
    site, monkeypatch
):
    # A log answers the locator's path with another registration's sealed evidence.
    other = str(uuid4())
    original = TrustedLog.get

    async def get(self, path):
        return await original(self, path.replace(other, str(_EAST.binding.registration_id)))

    monkeypatch.setattr(TrustedLog, "get", get)
    _, resolve = _resolver(_BADGE.replace(str(_EAST.binding.registration_id), other))
    result, adapter, partner = await _badge_call(site, replace(site.peer, resolve_txt=resolve))
    assert result is None
    assert not adapter.calls
    assert not partner.requests


async def test_badge_registration_must_list_the_served_certificate(site, tmp_path):
    # This leaf is trusted for the right DNS name, but absent from validServerCerts.
    pem = tmp_path / "other.pem"
    tls = generate(_EAST.binding).partner_tls(pem)
    _, resolve = _resolver(_BADGE)
    peer = replace(site.peer, tls=tls, resolve_txt=resolve)
    result, adapter, partner = await _badge_call(site, peer, pem=pem)
    assert result is None
    assert not adapter.calls
    assert not partner.requests


async def test_badge_must_match_a_configured_pin(site):
    _, resolve = _resolver(_BADGE)
    pin = _EAST.binding.model_copy(update={"registration_id": uuid4()})
    peer = replace(site.peer, expected=pin, resolve_txt=resolve)
    result, adapter, partner = await _badge_call(site, peer)
    assert result is None
    assert not adapter.calls
    assert not partner.requests


@pytest.mark.parametrize("problem", ["valid", "missing", "invalid"])
async def test_evidence_headers_present_never_fall_back_to_the_badge(site, problem):
    asked, resolve = _resolver(_BADGE)
    headers = site.headers.copy()
    if problem == "missing":
        headers.pop("X-SCITT-Receipt")
    elif problem == "invalid":
        headers["X-ANS-Status-Token"] = "invalid"
    # `evidence` turns off Task 2d's cross-check, so any lookup here would be a fallback.
    peer = replace(site.peer, resolve_txt=resolve, unpinned="evidence")
    result, adapter, partner = await _badge_call(site, peer, headers=headers)
    assert asked == []
    if problem == "valid":
        assert result is not None
        assert not result.is_error
        assert partner.accepted.keys() == adapter.calls.keys()
    else:
        assert result is None
        assert not adapter.calls
        assert not partner.requests


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (
            {
                "Status": 0,
                "Answer": [
                    {
                        "name": "_ans-badge.agent.example.",
                        "type": 16,
                        "data": '"v=ans-badge1; " "url=https://t/"',
                    }
                ],
            },
            ("v=ans-badge1; url=https://t/",),
        ),
        (
            {
                "Status": 0,
                "Answer": [{"name": "_ans-badge.agent.example", "type": 5, "data": "alias."}],
            },
            (),
        ),
        ({"Status": 3}, ()),
    ],
)
async def test_default_resolver_reads_txt_strings_over_https(answer, expected):
    seen = []

    def serve(request):
        seen.append(request)
        return httpx.Response(200, json=answer)

    records = await doh_txt("_ans-badge.agent.example", transport=httpx.MockTransport(serve))
    assert records == expected
    [request] = seen
    assert request.url.scheme == "https"
    assert request.url.params["name"] == "_ans-badge.agent.example"
    assert request.url.params["type"] == "TXT"


async def test_default_resolver_refuses_a_failed_lookup():
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json={"Status": 2}))
    with pytest.raises(ValueError, match="TXT"):
        await doh_txt("_ans-badge.agent.example", transport=transport)


async def _delegated_router(site, check, audit):
    """A Router and presenter built from one RouterWiring that shares one delegation check."""
    signer, caller_log = await issue_identity(_BINDING)
    ctx = _context(site.peer.url)
    wiring = RouterWiring(
        context_factory=factories.context_factory(),
        vendor_client_factory=presenter_factory(_RECORD, signer, site.peer, check),
        delegation_active=check,
    )
    router = await build_router_from_bundle(
        bundle=ctx.bundle, opa_binary="", audit=audit, wiring=wiring
    )
    router.policy_evaluator = factories.AllowAllPolicyEvaluator()
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    return router, ctx, partner


async def _forward(router, ctx):
    return await router.forward(
        ctx.family_name, ctx.family, "update_issue", _ACTION, caller=_CALLER
    )


async def test_router_refuses_a_withdrawn_delegation_before_the_presenter(site):
    audit = factories.CapturingAuditSink()
    router, ctx, partner = await _delegated_router(site, lambda _: False, audit)
    async with serving_http(
        partner.app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)
    ):
        with pytest.raises(McpRefusal) as refused:
            await _forward(router, ctx)
    assert refused.value.reason_code == "delegation_inactive"
    assert audit.events[-1].reason_code == "delegation_inactive"
    assert not router.vendor_clients[ctx.family_name].calls
    assert not partner.requests


async def test_delegation_withdrawn_after_the_router_check_is_refused_by_the_presenter(site):
    audit = factories.CapturingAuditSink()
    active = [True]
    router, ctx, _ = await _delegated_router(site, lambda _: active[0], audit)
    seen = []

    async def withdraw(request):
        seen.append(request.method)
        active[0] = False
        return Response(headers=site.headers)

    app = Starlette(routes=[Route(PATH, withdraw, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(McpRefusal) as refused:
            await _forward(router, ctx)
    assert refused.value.reason_code == "vendor_unreachable"
    assert seen == ["HEAD"]
    assert not router.vendor_clients[ctx.family_name].calls


async def test_without_a_delegation_check_the_router_and_presenter_sign_as_before(site):
    audit = factories.CapturingAuditSink()
    router, ctx, partner = await _delegated_router(site, None, audit)
    async with serving_http(
        partner.app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)
    ):
        result = await _forward(router, ctx)
    assert not result.is_error
    presenter = router.vendor_clients[ctx.family_name]
    assert partner.accepted.keys() == presenter.calls.keys()
    assert router.delegation_active is None
    assert presenter.delegation_active is None


@pytest.mark.parametrize(("limit", "accepted"), [(60, False), (180, True), (None, True)])
async def test_partner_status_older_than_the_declared_limit_is_refused(
    site, monkeypatch, limit, accepted
):
    # Threat row H2: the partner's own status token gets the same age limit as the caller's.
    later = time.time() + 120
    clock = SimpleNamespace(time=lambda: later, monotonic=time.monotonic)
    monkeypatch.setattr(ans_log, "time", clock)
    peer = replace(site.peer, max_status_age=limit)
    result, adapter, partner = await _badge_call(site, peer, headers=site.headers)
    if accepted:
        assert result is not None
        assert not result.is_error
    else:
        assert result is None
        assert not adapter.calls
        assert not partner.requests


def test_trust_config_bounds_the_partner_status_age(tmp_path):
    logs = {"east-log": object()}
    assert TrustConfig.load().peer(PARTNER_URL, logs).max_status_age == 240
    for limit in (0, 301, True):
        config = TrustConfig.load().model_dump(mode="json")
        (tmp_path / "ans-trust.json").write_text(json.dumps({**config, "max_status_age": limit}))
        with pytest.raises(ValueError, match="max_status_age"):
            TrustConfig.load(tmp_path)


async def test_deprecated_partner_is_accepted_and_logged_as_a_migration_signal(
    site, monkeypatch, tmp_path
):
    leaf = x509.load_pem_x509_certificate(site.pem.read_bytes())
    other = _EAST.binding.model_copy(update={"registry": "west-log", "registration_id": uuid4()})
    registry = TrustConfig.load().registries[other.registry]
    with monkeypatch.context() as patch:
        patch.setattr(ans_fixture, "_certificate", lambda _: (None, leaf))
        fixture = generate(other, registry.origin, status="DEPRECATED")
    path = f"/v1/agents/{other.registration_id}"
    async with registry.open(other.registry, tmp_path, transport=fixture.transport()) as west:
        with capture_logs() as logs:
            verified = await west.verify_server(
                certificate=leaf,
                receipt=fixture.responses[f"{path}/receipt"],
                token=fixture.responses[f"{path}/status-token"],
                host=httpx.URL(site.peer.url).host,
            )
    assert verified == other
    [entry] = [entry for entry in logs if entry["event"] == "ans.status.deprecated"]
    assert entry["role"] == "partner"
    assert entry["registration_id"] == str(other.registration_id)
    assert entry["ans_name"] == other.ans_name
    assert entry["registry"] == "west-log"


_CORRELATION = "11111111-2222-4333-8444-555555555555"


def _ans_events(ctx):
    return [e for e in ctx.audit.events if e.event_type == "odis.bridge.ans_signed_request"]


async def test_each_signed_request_leaves_one_durable_audit_event(site):
    # Threat rows F2 and G4: the Router's correlation ID, the proof and the partner's
    # request ID are joined in the Router's audit trail, not only in memory.
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
    port = httpx.URL(site.peer.url).port
    async with serving_http(partner.app, port=port, ssl_certfile=str(site.pem)):
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    assert not result.is_error
    [event] = _ans_events(ctx)
    [(jti, request_id)] = partner.accepted.items()
    assert event.correlation_id == _CORRELATION
    assert event.bundle_id == ctx.bundle.bundle_id
    assert event.extra["proof_jti"] == jti
    assert event.extra["partner_request_id"] == request_id
    assert event.extra["completed"] is True
    assert event.extra["partner"] == {
        "registry": _EAST.binding.registry,
        "ans_name": _EAST.binding.ans_name,
        "registration_id": str(_EAST.binding.registration_id),
    }
    assert event.extra["target"] == {
        "family": ctx.family_name,
        "endpoint_id": ctx.family.vendor_mcp.endpoint_id,
    }


async def test_a_signed_request_whose_reply_fails_is_still_audited(site):
    signer, _ = await issue_identity(_BINDING)
    ctx = _context(site.peer.url)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)

    async def reply(request):
        if request.method == "POST":
            return Response("unverified", headers={"X-Request-ID": "untrusted"})
        return Response(headers=site.headers)

    app = Starlette(routes=[Route(PATH, reply, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    [event] = _ans_events(ctx)
    [jti] = adapter.calls
    assert event.correlation_id == _CORRELATION
    assert event.extra["proof_jti"] == jti
    assert event.extra["partner_request_id"] is None
    assert event.extra["completed"] is False


async def test_unsigned_refusals_leave_no_signed_request_event(site):
    signer, _ = await issue_identity(_BINDING)
    ctx = _context(site.peer.url)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer, delegation_active=lambda _: False)
    with pytest.raises(VendorUnreachable):
        await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    assert not _ans_events(ctx)


_OTHER_ID = _BADGE.replace(str(_EAST.binding.registration_id), str(uuid4()))
_OTHER_LOG = _BADGE.replace("tl.east", "tl.west")


@pytest.mark.parametrize(
    ("records", "accepted"),
    [
        ([_BADGE], True),
        ([_OTHER_ID], False),
        ([_OTHER_LOG], False),
        ([_OTHER_ID, _BADGE], True),
        ([_OTHER_LOG, _OTHER_ID], False),
        ([], False),
    ],
    ids=["named", "other-registration", "other-log", "several-one-named", "several-none", "none"],
)
async def test_unpinned_partner_must_be_the_registration_its_badge_record_names(
    site, records, accepted
):
    # Threat rows A1, C1, E1: the partner's headers carry valid evidence in every case.
    asked, resolve = _resolver(*records)
    peer = replace(site.peer, resolve_txt=resolve)
    assert peer.expected is None
    assert peer.unpinned == "badge"
    result, adapter, partner = await _badge_call(site, peer, headers=site.headers)
    assert asked == ["_ans-badge.jira.east.example.test"]
    if accepted:
        assert result is not None
        assert not result.is_error
        assert partner.accepted.keys() == adapter.calls.keys()
    else:
        assert result is None
        assert not adapter.calls
        assert not partner.requests


@pytest.mark.parametrize("unpinned", ["badge", "evidence", "refuse"])
async def test_pinned_partner_is_checked_as_before_without_a_dns_lookup(site, unpinned):
    asked, resolve = _resolver()
    peer = replace(site.peer, expected=_EAST.binding, resolve_txt=resolve, unpinned=unpinned)
    result, adapter, partner = await _badge_call(site, peer, headers=site.headers)
    assert asked == []
    assert result is not None
    assert not result.is_error
    assert partner.accepted.keys() == adapter.calls.keys()


async def test_evidence_setting_keeps_accepting_any_registration_for_the_host(site):
    asked, resolve = _resolver(_OTHER_ID)
    peer = replace(site.peer, resolve_txt=resolve, unpinned="evidence")
    result, _, _ = await _badge_call(site, peer, headers=site.headers)
    assert asked == []
    assert result is not None
    assert not result.is_error


async def test_refuse_setting_never_contacts_an_unpinned_destination(site):
    asked, resolve = _resolver(_BADGE)
    peer = replace(site.peer, resolve_txt=resolve, unpinned="refuse")
    seen = []

    async def record(request):
        seen.append(request.method)
        return Response(headers=site.headers)

    signer, _ = await issue_identity(_BINDING)
    adapter = JiraPresenter(_context(peer.url), _RECORD, signer, peer)
    app = Starlette(routes=[Route(PATH, record, methods=["HEAD", "POST"])])
    async with serving_http(app, port=httpx.URL(peer.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id="local")
    assert seen == []
    assert asked == []
    assert not adapter.calls


def test_unpinned_partners_setting_defaults_to_badge(tmp_path):
    logs = {"east-log": object()}
    assert TrustConfig.load().peer(PARTNER_URL, logs).unpinned == "badge"
    config = TrustConfig.load().model_dump(mode="json")
    for value, expected in (("evidence", "evidence"), ("refuse", "refuse")):
        (tmp_path / "ans-trust.json").write_text(json.dumps({**config, "unpinned_partners": value}))
        assert TrustConfig.load(tmp_path).peer(PARTNER_URL, logs).unpinned == expected
    (tmp_path / "ans-trust.json").write_text(json.dumps({**config, "unpinned_partners": "pin"}))
    with pytest.raises(ValueError, match="unpinned_partners"):
        TrustConfig.load(tmp_path)
    with pytest.raises(ValueError, match="unpinned"):
        replace(TrustConfig.load().peer(PARTNER_URL, logs), unpinned="pin")


async def test_audit_when_connection_exit_raises(site):
    # Review item 1: a reply verified, then the connection's exit failed. The partner has
    # the change, so the audit event must exist and say the request completed.
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)
    real = site.peer

    class Peer:
        url = real.url
        logs = real.logs

        @asynccontextmanager
        async def connect(self):
            async with real.connect() as pair:
                yield pair
            # Stand-in for a close error or timeout at connection exit.
            message = "Could not complete an authenticated ANS request"
            raise ValueError(message)

    adapter = JiraPresenter(ctx, _RECORD, signer, Peer())
    async with serving_http(partner.app, port=httpx.URL(real.url).port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    [event] = _ans_events(ctx)
    [(jti, request_id)] = partner.accepted.items()
    assert event.extra["proof_jti"] == jti
    assert event.extra["completed"] is True
    assert event.extra["partner_request_id"] == request_id


async def test_failed_signing_leaves_no_signed_request_event(site, monkeypatch):
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)

    def refuse(_request):
        message = "ANS evidence is outside its validity window"
        raise ValueError(message)

    monkeypatch.setattr(signer, "sign", refuse)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
    port = httpx.URL(site.peer.url).port
    async with serving_http(partner.app, port=port, ssl_certfile=str(site.pem)):
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    assert not _ans_events(ctx)
    assert not partner.requests


async def test_timeout_bounds_the_exchange_not_the_callers_own_work(site, monkeypatch):
    monkeypatch.setattr(ans_peer, "_TIMEOUT", 0.2)
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    port = httpx.URL(site.peer.url).port
    async with (
        serving_http(partner.app, port=port, ssl_certfile=str(site.pem)),
        site.peer.connect() as (_, send),
    ):
        await asyncio.sleep(0.4)
        request = httpx.Request("POST", site.peer.url, json=_ACTION)
        signer.sign(request)
        response = await send(request)
    assert response.is_success


@pytest.mark.parametrize(
    "values",
    [[b"A" * 60000], [b"one", b"two"], [b"id\x1b[31mred"], [b"id\x07"], [b"A" * 129]],
    ids=["huge", "two", "esc", "bel", "129"],
)
async def test_partner_request_id_is_kept_only_when_short_and_printable(site, values, capsys):
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
    inner = partner.app

    async def app(scope, receive, send):
        async def wrapped(message):
            if message["type"] == "http.response.start" and scope["method"] == "POST":
                kept = [h for h in message["headers"] if h[0].lower() != b"x-request-id"]
                message = {**message, "headers": kept + [(b"x-request-id", v) for v in values]}
            await send(message)

        await inner(scope, receive, wrapped)

    async with serving_http(app, port=httpx.URL(site.peer.url).port, ssl_certfile=str(site.pem)):
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    assert not result.is_error
    [event] = _ans_events(ctx)
    assert event.extra["partner_request_id"] is None
    assert list(adapter.calls.values()) == [(_CORRELATION, None)]
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "AAAA" not in out


async def test_partner_request_id_at_the_limit_is_kept(site):
    signer, caller_log = await issue_identity(_BINDING)
    partner = Partner(_BINDING, caller_log, url=site.peer.url, headers=site.headers)
    ctx = _context(site.peer.url)
    adapter = JiraPresenter(ctx, _RECORD, signer, site.peer)
    port = httpx.URL(site.peer.url).port
    async with serving_http(partner.app, port=port, ssl_certfile=str(site.pem)):
        await adapter.call_tool("update_issue", _ACTION, correlation_id=_CORRELATION)
    [event] = _ans_events(ctx)
    assert event.extra["partner_request_id"] == next(iter(partner.accepted.values()))


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {"Status": 0, "Answer": ["text"]},
        {"Status": 0, "Answer": [{"type": 16, "name": 5, "data": "x"}]},
        {"Status": 0, "Answer": {"type": 16}},
    ],
    ids=["list-body", "string-entry", "non-string-name", "answer-object"],
)
async def test_malformed_doh_answer_is_a_refusal_not_an_internal_error(site, answer):
    def transport():
        return httpx.MockTransport(lambda _: httpx.Response(200, json=answer))

    async def resolve(name):
        return await doh_txt(name, transport=transport())

    with pytest.raises(ValueError, match="TXT"):
        await resolve("_ans-badge.agent.example")
    result, _, partner = await _badge_call(site, replace(site.peer, resolve_txt=resolve))
    assert result is None
    assert not partner.requests


async def test_default_resolver_ignores_answers_for_another_name():
    answer = {
        "Status": 0,
        "Answer": [
            {"type": 16, "name": "_ans-badge.other.example.", "data": '"v=ans-badge1; url=x"'},
            {"type": 16, "name": "_ANS-badge.Agent.Example.", "data": '"v=ans-badge1; url=y"'},
        ],
    }
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=answer))
    records = await doh_txt("_ans-badge.agent.example", transport=transport)
    assert records == ("v=ans-badge1; url=y",)


@pytest.mark.parametrize("version", ["version=v2.0.0", "version=1.0.0", "version=V1.0.0"])
async def test_badge_record_with_another_version_does_not_name_the_partner(site, version):
    # Review item 5: valid headers, unpinned; the record names this log and ID but another name.
    _, resolve = _resolver(_BADGE.replace("version=v1.0.0", version))
    result, adapter, partner = await _badge_call(
        site, replace(site.peer, resolve_txt=resolve), headers=site.headers
    )
    assert result is None
    assert not adapter.calls
    assert not partner.requests


@pytest.mark.parametrize("limit", [True, 0, 0.5, "30", 301, -1])
async def test_library_types_validate_the_status_age_limit(site, limit):
    signer, _ = await issue_identity(_BINDING)
    with pytest.raises(ValueError, match="max_status_age"):
        replace(site.peer, max_status_age=limit)
    with pytest.raises(ValueError, match="max_status_age"):
        replace(signer, max_status_age=limit)
    with pytest.raises(ValueError, match="max_status_age"):
        AnsIdentity(log=None, binding=_BINDING, profile=2, max_status_age=limit)
