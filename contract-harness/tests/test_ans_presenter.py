"""The OpenShell example's caller proof, Router decisions and HTTPS exchange."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import uuid4

import httpx
import jwt
import pytest
from ans_config import caller_identity, registration
from ans_demo import DemoPolicy, JiraPresenter, _check_run
from ans_fixture import partner_tls
from ans_partner import PATH, Partner
from ans_sdk import Artifacts
from openshell_demo import SUBJECT

from odis_harness.bridge.audit import CredentialHandle
from odis_harness.cli.builders import (
    RouterWiring,
    VendorClientContext,
    build_router_from_bundle,
)
from odis_harness.mcp_forwarder.identity import CallerIdentity
from odis_harness.mcp_forwarder.router import McpRefusal
from odis_harness.mcp_forwarder.transports import free_loopback_port, serving_http
from odis_harness.mcp_forwarder.vendor_client import (
    TRACE_HEADER_NAME,
    PresentationRefusedError,
    VendorUnreachable,
)
from tests import factories

pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_URL = f"https://partner.example{PATH}"
_RECORD = registration()
_BINDING = _RECORD.binding_for("local")
_CALLER = CallerIdentity.verified(SUBJECT)
_ACTION = {"issue_key": "APF-123", "fields": {"labels": ["odis-demo"]}}
_SIGNED = "odis.bridge.ans_signed_request"


@pytest.fixture
async def caller():
    async with caller_identity() as (_, signer, keys):
        yield signer, keys


def _partner(keys, url=_URL, allowed=_BINDING):
    return Partner(keys, url=url, caller_id=allowed.registration_id, caller_name=allowed.ans_name)


def _context(url=_URL):
    family = factories.family(url=url)
    return VendorClientContext(
        family_name="jira-prod",
        family=family,
        bundle=replace(
            factories.bundle(family),
            actor=SUBJECT,
            expires_at=(datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
            bundle_id=_RECORD.policy_profile_ref,
        ),
        audit=factories.CapturingAuditSink(),
    )


async def test_method_b_uses_the_final_request_and_current_caller_evidence(caller):
    signer, _ = caller
    request = httpx.Request("POST", "https://Partner.Example:443/%2F", json=_ACTION)
    handle = signer.sign(request)
    proof = request.headers["dpop"]
    claims = jwt.decode(proof, signer.dpop.certificate.public_key(), algorithms=["ES256"])
    assert claims["htm"] == "POST"
    assert claims["htu"] == "https://partner.example/%2F"
    assert claims["ans_profile"] == 1
    assert "ath" not in claims
    assert handle == CredentialHandle.of(proof)
    assert Artifacts.from_headers(request.headers.raw) == signer.supplier.current()[0]
    with pytest.raises(ValueError, match="unsigned"):
        signer.sign(request)


@pytest.mark.parametrize(
    ("url", "headers"),
    [
        ("http://partner.example/", {}),
        ("https://user@partner.example/", {}),
        (f"{_URL}?query=a", {}),
        (f"{_URL}#part", {}),
        (_URL, {"Authorization": "Bearer private"}),
        (_URL, {"X-SCITT-Receipt": "other"}),
        (_URL, {"X-ANS-Status-Token": "other"}),
    ],
)
async def test_signer_refuses_credentials_and_unsigned_url_components(caller, url, headers):
    signer, _ = caller
    request = httpx.Request("POST", url, headers=headers, json=_ACTION)
    with pytest.raises(ValueError, match="unsigned"):
        signer.sign(request)
    assert "dpop" not in request.headers


@pytest.mark.parametrize("header", ["X-SCITT-Receipt", "X-ANS-Status-Token", "DPoP"])
async def test_receiver_rejects_invalid_and_duplicate_evidence(caller, header):
    signer, keys = caller
    partner = _partner(keys)
    request = httpx.Request("POST", _URL, json=_ACTION)
    signer.sign(request)
    altered = request.headers.copy()
    if header == "DPoP":
        altered[header] = "invalid"
    else:
        raw = base64.b64decode(altered[header])
        altered[header] = base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode()
    duplicate = [*request.headers.multi_items(), (header, request.headers[header])]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        for headers in (altered, duplicate):
            response = await client.post(_URL, content=request.content, headers=headers)
            assert response.status_code == 401
    assert not partner.verified
    assert not partner.labels


async def test_receiver_checks_url_body_and_replay_before_updating(caller):
    signer, keys = caller
    partner = _partner(keys)
    request = httpx.Request("POST", _URL, json=_ACTION)
    handle = signer.sign(request)
    wrong_url = httpx.Request("POST", f"{_URL}/elsewhere", json=_ACTION)
    signer.sign(wrong_url)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        assert (await client.post(_URL, json=_ACTION, headers=wrong_url.headers)).status_code == 401
        changed = await client.post(_URL, content=request.content + b" ", headers=request.headers)
        assert changed.status_code == 401
        assert not partner.verified
        pair = await asyncio.gather(client.send(request), client.send(request))
        assert sorted(r.status_code for r in pair) == [200, 401]
    assert set(partner.verified) == {handle.fingerprint}


async def test_receiver_distinguishes_untrusted_proof_from_unauthorized_caller(caller):
    signer, keys = caller
    other = _BINDING.model_copy(update={"registration_id": uuid4()})
    async with caller_identity() as (_, _, other_keys):
        for partner, status in (
            (_partner(other_keys), 401),
            (_partner(keys, allowed=other), 403),
        ):
            request = httpx.Request("POST", _URL, json=_ACTION)
            signer.sign(request)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
                assert (await client.send(request)).status_code == status
            assert not partner.labels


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
async def test_grant_and_signer_must_belong_to_the_same_registration(changes, caller):
    signer, _ = caller
    with pytest.raises(ValueError, match=r"Grant|Registration"):
        JiraPresenter(_context(), _RECORD.model_copy(update=changes), signer, Mock())


async def test_presenter_only_posts_once_to_the_granted_https_destination(caller):
    signer, _ = caller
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
            replace(ctx, family=factories.family(url=_URL, default_mode="permissive")),
            _context("http://partner.example/"),
        ):
            with pytest.raises(ValueError, match="Grant"):
                JiraPresenter(wrong, _RECORD, signer, client)
        adapter = JiraPresenter(ctx, _RECORD, signer, client)
        for name, args in (("other_tool", _ACTION), ("update_issue", {**_ACTION, "fields": {}})):
            with pytest.raises(PresentationRefusedError):
                await adapter.call_tool(name, args, correlation_id=str(uuid4()))
        assert not sent
        assert not ctx.audit.events
        result = await adapter.call_tool("update_issue", _ACTION, correlation_id=str(uuid4()))
    assert result.is_error
    [request] = sent
    assert request.method == "POST"
    assert str(request.url) == _URL
    assert "authorization" not in request.headers
    assert TRACE_HEADER_NAME not in request.headers
    assert json.loads(request.content) == _ACTION
    [event] = ctx.audit.events
    assert event.extra["http_status"] == 307
    assert event.extra["partner_request_id"] is None
    for header in ("dpop", "x-scitt-receipt", "x-ans-status-token"):
        assert request.headers[header] not in ctx.audit.output.getvalue()


@pytest.mark.requires_opa
async def test_only_router_approved_updates_are_signed(opa_binary, capsys, caller, tmp_path):
    signer, keys = caller
    port = free_loopback_port()
    url = f"https://127.0.0.1:{port}{PATH}"
    partner = _partner(keys, url)
    pem = tmp_path / "server.pem"
    ctx = _context(url)
    tls = partner_tls(pem)
    async with (
        serving_http(partner.app, port=port, ssl_certfile=str(pem)),
        httpx.AsyncClient(verify=tls, trust_env=False) as client,
    ):
        adapter = JiraPresenter(ctx, _RECORD, signer, client)
        router = factories.router(
            ctx.bundle,
            opa_binary=opa_binary,
            vendor=adapter,
            audit=ctx.audit,
            policy_evaluator=DemoPolicy(opa_binary=opa_binary, record=_RECORD),
        )
        for actor in (
            None,
            CallerIdentity(agent_id=SUBJECT),
            CallerIdentity.verified("spiffe://example.org/agent/other"),
        ):
            with pytest.raises(McpRefusal, match="deny"):
                await router.forward("jira-prod", ctx.family, "update_issue", _ACTION, caller=actor)
        for args in (
            {**_ACTION, "fields": {"summary": "no"}},
            {**_ACTION, "url": "https://elsewhere.example/"},
        ):
            with pytest.raises(McpRefusal, match="obligation_violation"):
                await router.forward("jira-prod", ctx.family, "update_issue", args, caller=_CALLER)
        assert _SIGNED not in ctx.audit.event_types
        assert partner.requests == 0
        assert "Signed POST" not in capsys.readouterr().out
        start = len(ctx.audit.events)

        async def update(issue):
            return await router.forward(
                "jira-prod",
                ctx.family,
                "update_issue",
                {**_ACTION, "issue_key": issue},
                caller=_CALLER,
            )

        assert not (await update("APF-123")).is_error
        with pytest.raises(McpRefusal, match="deny"):
            await update("OTHER-1")
        assert partner.requests == 1
        assert (await update("APF-222")).is_error

    trace = capsys.readouterr().out
    assert trace.index("[OPA] ALLOW") < trace.index("Signed POST") < trace.index("[partner]")
    assert trace.count("Signed POST") == 2
    assert all(value not in trace for value in signer.supplier.headers().values())
    events = [json.loads(line) for line in ctx.audit.output.getvalue().splitlines()][start:]
    assert _check_run(events, partner, SUBJECT) == 0
    assert partner.labels == ["odis-demo"]
    signed = [e for e in events if e["event_type"] == _SIGNED]
    assert [e["extra"]["http_status"] for e in signed] == [200, 403]
    for event in signed:
        assert event["extra"]["caller"] == _BINDING.model_dump(mode="json")
        assert event["extra"]["target"]["endpoint_id"] == ctx.family.vendor_mcp.endpoint_id
        assert event["bundle_id"] == ctx.bundle.bundle_id
        assert event["extra"]["partner_request_id"] == partner.verified[event["extra"]["proof"]]
        assert not event["apf_semantic_enforcement"]


@pytest.mark.parametrize("answers", [[False], [None], [True, False], [True, None], [True, True]])
async def test_delegation_is_checked_at_dispatch_and_again_before_signing(
    caller, answers, monkeypatch
):
    signer, keys = caller
    sign = Mock(wraps=signer.dpop.sign)
    monkeypatch.setattr(signer.dpop, "sign", sign)
    partner = _partner(keys)
    ctx = _context()
    check = Mock(side_effect=answers)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
        router = await build_router_from_bundle(
            bundle=ctx.bundle,
            opa_binary="",
            audit=ctx.audit,
            wiring=RouterWiring(
                context_factory=factories.context_factory(),
                vendor_client_factory=lambda context: JiraPresenter(
                    context, _RECORD, signer, client
                ),
                delegation_active=check,
            ),
        )
        router.policy_evaluator = factories.AllowAllPolicyEvaluator()
        forward = router.forward("jira-prod", ctx.family, "update_issue", _ACTION, caller=_CALLER)
        if all(answers):
            assert not (await forward).is_error
            sign.assert_called_once()
            assert partner.requests == 1
            assert ctx.audit.event_types == [_SIGNED, "odis.mcp.forward"]
        else:
            with pytest.raises(McpRefusal, match="delegation_inactive"):
                await forward
            sign.assert_not_called()
            assert ctx.audit.event_types == ["odis.mcp.forward_refused"]
            assert ctx.audit.events[0].reason_code == "delegation_inactive"
            assert partner.requests == 0
    assert [call.args for call in check.call_args_list] == [(ctx.bundle,)] * len(answers)


async def test_expired_registration_or_unavailable_evidence_stops_before_signing(
    caller, monkeypatch
):
    signer, _ = caller
    ctx = _context()
    adapter = JiraPresenter(ctx, _RECORD, signer, Mock())
    router = factories.router(
        ctx.bundle,
        opa_binary="",
        vendor=adapter,
        audit=ctx.audit,
        policy_evaluator=factories.AllowAllPolicyEvaluator(),
    )
    with monkeypatch.context() as patch:
        patch.setattr(type(_RECORD), "current", lambda self: False)
        with pytest.raises(McpRefusal, match="deny"):
            await router.forward("jira-prod", ctx.family, "update_issue", _ACTION, caller=_CALLER)
    await signer.supplier.aclose()
    with pytest.raises(McpRefusal, match="presentation_failed"):
        await router.forward("jira-prod", ctx.family, "update_issue", _ACTION, caller=_CALLER)
    assert _SIGNED not in ctx.audit.event_types
    adapter.client.send.assert_not_called()


@pytest.mark.parametrize("error", [httpx.ReadTimeout, asyncio.CancelledError])
async def test_no_response_still_records_one_signature_and_never_retries(caller, error):
    signer, _ = caller
    ctx = _context()
    fail = Mock(side_effect=error("interrupted"))
    correlation = str(uuid4())
    async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as client:
        adapter = JiraPresenter(ctx, _RECORD, signer, client)
        expected = VendorUnreachable if error is httpx.ReadTimeout else error
        with pytest.raises(expected):
            await adapter.call_tool("update_issue", _ACTION, correlation_id=correlation)
    fail.assert_called_once()
    [event] = ctx.audit.events
    assert event.event_type == _SIGNED
    assert event.correlation_id == correlation
    assert event.extra["http_status"] is None
    assert event.extra["partner_request_id"] is None
    assert (
        event.extra["proof"]
        == CredentialHandle.of(fail.call_args.args[0].headers["dpop"]).fingerprint
    )


async def test_tls_failure_never_delivers_request(caller, tmp_path):
    signer, keys = caller
    port = free_loopback_port()
    url = f"https://127.0.0.1:{port}{PATH}"
    partner = _partner(keys, url)
    pem = tmp_path / "partner.pem"
    partner_tls(pem)
    ctx = _context(url)
    async with (
        serving_http(partner.app, port=port, ssl_certfile=str(pem)),
        httpx.AsyncClient(trust_env=False) as client,
    ):
        adapter = JiraPresenter(ctx, _RECORD, signer, client)
        with pytest.raises(VendorUnreachable):
            await adapter.call_tool("update_issue", _ACTION, correlation_id=str(uuid4()))
    assert partner.requests == 0
    assert ctx.audit.event_types == [_SIGNED]
    assert ctx.audit.events[0].extra["http_status"] is None


@pytest.mark.parametrize("values", [["a", "b"], ["x" * 129], [""], ["bad\nvalue"]])
async def test_unusable_partner_request_id_is_omitted(caller, values):
    signer, _ = caller
    ctx = _context()
    headers = [("X-Request-ID", value) for value in values]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, headers=headers))
    ) as client:
        adapter = JiraPresenter(ctx, _RECORD, signer, client)
        await adapter.call_tool("update_issue", _ACTION, correlation_id=str(uuid4()))
    [event] = ctx.audit.events
    assert event.extra["http_status"] == 200
    assert event.extra["partner_request_id"] is None
