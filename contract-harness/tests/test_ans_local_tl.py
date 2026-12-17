"""Exercise the host configuration and SDK refresh against a simulated local TL."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import time
from uuid import uuid4

import cbor2
import httpx
import pytest
from ans_config import Registry, caller_identity, registration
from ans_demo import main
from ans_fixture import _sign1, generate
from ans_partner import Partner
from ans_sdk import ANSError, Artifacts, VerificationError, verify_artifacts
from ans_sdk.errors import APIError, InactiveAgent, UnknownKey
from ans_sdk.scitt import TOKEN_TYPE
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from odis_harness.paths import repo_root

pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_DEMO = repo_root() / "examples" / "openshell-gated-agent"
_BINDING = registration().binding_for("local")
_RECEIPT = f"/v1/agents/{_BINDING.registration_id}/receipt"
_STATUS = f"/v1/agents/{_BINDING.registration_id}/status-token"
_ROOTS = "/root-keys"
_DESTINATION = "https://partner.example/update_issue"


@pytest.fixture
def log(tmp_path, monkeypatch):
    fixture = generate(_BINDING, "ans-demo")
    for name in ("agent-registration.json", "ans-presenter.json"):
        (tmp_path / name).write_bytes((_DEMO / name).read_bytes())
    (tmp_path / "identity.pem").write_bytes(fixture.certificate.public_bytes(Encoding.PEM))
    (tmp_path / "identity.key").write_bytes(
        fixture.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    requests = []

    async def handle(self, request):
        assert request.method == "GET"
        assert request.url.host == "127.0.0.1"
        assert request.url.scheme == "http"
        assert "authorization" not in request.headers
        requests.append(request.url)
        value = fixture.responses[request.url.path]
        if isinstance(value, int):
            return httpx.Response(value, request=request)
        return httpx.Response(200, content=value, request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    return fixture.responses, requests


def _issue_status(responses, changes):
    """Publish another trusted log key and a status token signed under that key."""
    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).hexdigest()[:8]
    responses[_ROOTS] += f"ans-demo+{kid}+".encode() + base64.b64encode(spki) + b"\n"
    claims = cbor2.loads(cbor2.loads(responses[_STATUS]).value[2])
    responses[_STATUS] = _sign1(key, cbor2.dumps({**claims, **changes}), {3: TOKEN_TYPE})


@pytest.mark.parametrize("status", ["ACTIVE", "WARNING", "DEPRECATED"])
async def test_valid_cached_status_and_prefixed_version_work_without_runtime_log_calls(
    tmp_path, log, status
):
    responses, requests = log
    now = int(time.time())
    _issue_status(responses, {2: status, 3: now - 242, 4: now + 3358})
    async with caller_identity(tmp_path, tl_port=18091) as (record, signer, keys):
        assert signer.binding == record.binding_for("local")
        partner = Partner(
            keys,
            url=_DESTINATION,
            caller_id=_BINDING.registration_id,
            caller_name=_BINDING.ans_name,
        )
        action = {"issue_key": "APF-123", "fields": {"labels": ["one"]}}
        request = httpx.Request("POST", _DESTINATION, json=action)
        signer.sign(request)
        assert Artifacts.from_headers(request.headers.raw) == Artifacts(
            responses[_RECEIPT], responses[_STATUS]
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
            assert (await client.send(request)).status_code == 200
        assert partner.labels == ["one"]
    assert [url.path for url in requests] == [_ROOTS, _STATUS, _RECEIPT]
    assert all(url.port == 18091 for url in requests)
    with pytest.raises(VerificationError, match="no current"):
        signer.sign(httpx.Request("POST", _DESTINATION))


async def test_only_the_selected_registry_can_supply_identity_and_pinned_keys(tmp_path, log):
    responses, requests = log
    record_file = tmp_path / "agent-registration.json"
    record = json.loads(record_file.read_text())
    bindings = record["extensions"]["ans-v1"]["bindings"]
    bindings.insert(0, {**bindings[0], "registry": "other", "registration_id": str(uuid4())})
    record_file.write_text(json.dumps(record))
    config_file = tmp_path / "ans-presenter.json"
    config = json.loads(config_file.read_text())
    config["registries"]["local"]["root_keys"] = "pinned.txt"
    config_file.write_text(json.dumps(config))
    (tmp_path / "pinned.txt").write_bytes(responses[_ROOTS])
    async with caller_identity(tmp_path) as (_, signer, _):
        assert signer.binding == _BINDING
        _issue_status(responses, {})
        with pytest.raises(UnknownKey):
            await signer.supplier.refresh()
    assert [url.path for url in requests] == [_STATUS, _RECEIPT, _STATUS]


@pytest.mark.parametrize("problem", ["absent", "duplicate", "other", "expired", "suspended"])
async def test_registration_requires_one_current_binding_before_any_tl_request(
    tmp_path, log, problem
):
    _, requests = log
    file = tmp_path / "agent-registration.json"
    record = json.loads(file.read_text())
    bindings = record["extensions"]["ans-v1"]["bindings"]
    if problem == "absent":
        record.pop("extensions")
    elif problem == "duplicate":
        bindings.append({**bindings[0], "registration_id": str(uuid4())})
    elif problem == "other":
        bindings[0]["registry"] = "unconfigured"
    elif problem == "expired":
        record["valid_until"] = "2000-01-01T00:00:00Z"
    else:
        record["lifecycle_state"] = "suspended"
    file.write_text(json.dumps(record))
    with pytest.raises(ValueError, match=r"registration|binding|lifecycle_state"):
        async with caller_identity(tmp_path):
            pytest.fail("accepted an unusable registration")
    assert not requests


@pytest.mark.parametrize(
    "url",
    [
        "http://tl.example",
        "http://localhost:18081",
        "https://tl.example/not-an-origin",
        "https://user@tl.example",
        "http://127.0.0.1:18081?query",
    ],
)
def test_only_literal_loopback_is_eligible_for_plain_http(url):
    with pytest.raises(ValueError, match="HTTPS origin"):
        Registry(origin="ans-demo", url=url).client(None)


def test_remote_log_cannot_be_redirected_by_the_demo_port_override():
    with pytest.raises(ValueError, match="loopback"):
        Registry(origin="ans-demo", url="https://log.example").client(1234)


@pytest.mark.parametrize(
    "problem",
    ["id", "name", "expired", "revoked", "certificate", "key", "receipt", "token", "origin"],
)
async def test_enrollment_and_log_evidence_must_agree_before_startup(tmp_path, log, problem):
    responses, _ = log
    if problem == "certificate":
        _issue_status(responses, {6: []})
    elif problem == "key":
        key = ec.generate_private_key(ec.SECP256R1())
        (tmp_path / "identity.key").write_bytes(
            key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        )
    elif problem == "origin":
        responses[_ROOTS] = responses[_ROOTS].replace(b"ans-demo+", b"other+")
    elif problem in {"receipt", "token"}:
        path = _RECEIPT if problem == "receipt" else _STATUS
        responses[path] = responses[path][:-1]
    else:
        now = int(time.time())
        changes = {
            "id": {1: str(uuid4())},
            "name": {5: "ans://v2.0.0.jira.example.test"},
            "expired": {3: now - 3601, 4: now - 1},
            "revoked": {2: "REVOKED"},
        }
        _issue_status(responses, changes[problem])
    with pytest.raises(ANSError):
        async with caller_identity(tmp_path):
            pytest.fail("accepted invalid caller identity or evidence")


@pytest.mark.parametrize("code", [410, 503])
async def test_live_failure_never_substitutes_generated_evidence(
    tmp_path, log, code, monkeypatch, capsys
):
    responses, _ = log
    responses[_STATUS] = code
    monkeypatch.setattr(sys, "argv", ["ans_demo.py", "--local-tl", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        await main()
    assert stopped.value.code == 2
    output = capsys.readouterr()
    assert "ANS fixture" not in output.out
    assert f"HTTP {code}" in output.err


async def test_background_refresh_rotates_the_log_key_and_reuses_the_receipt(
    tmp_path, log, monkeypatch
):
    responses, requests = log
    now = int(time.time())
    _issue_status(responses, {3: now - 2000, 4: now + 1600})
    async with caller_identity(tmp_path) as (_, signer, keys):
        initial, evidence = signer.supplier.current()
        _issue_status(responses, {3: now, 4: now + 3600})
        refreshed = asyncio.Event()
        refresh = signer.supplier.refresh

        async def observe_refresh(**kwargs):
            await refresh(**kwargs)
            refreshed.set()

        monkeypatch.setattr(signer.supplier, "refresh", observe_refresh)
        await asyncio.wait_for(refreshed.wait(), 4)
        request = httpx.Request("POST", _DESTINATION)
        signer.sign(request)
        pair = Artifacts.from_headers(request.headers.raw)
        assert pair.receipt == initial.receipt
        assert pair.status_token == responses[_STATUS]
        assert verify_artifacts(initial, keys) == evidence
        assert verify_artifacts(pair, keys).token.exp > evidence.token.exp
        paths = [url.path for url in requests]
        assert paths.count(_RECEIPT) == 1
        assert paths.count(_ROOTS) == 2
        assert set(paths) == {_STATUS, _RECEIPT, _ROOTS}


@pytest.mark.parametrize("problem", ["gone", "revoked", "removed"])
async def test_terminal_status_or_removed_certificate_stops_signing(tmp_path, log, problem):
    responses, _ = log
    async with caller_identity(tmp_path) as (_, signer, _):
        if problem == "gone":
            responses[_STATUS] = 410
            with pytest.raises(APIError):
                await signer.supplier.refresh()
        elif problem == "revoked":
            _issue_status(responses, {2: "REVOKED"})
            with pytest.raises(InactiveAgent):
                await signer.supplier.refresh()
        else:
            _issue_status(responses, {6: []})
            await signer.supplier.refresh()
        request = httpx.Request("POST", _DESTINATION)
        with pytest.raises(VerificationError):
            signer.sign(request)
        assert "dpop" not in request.headers


async def test_reused_token_and_transient_error_do_not_extend_the_signed_deadline(tmp_path, log):
    responses, _ = log
    async with caller_identity(tmp_path) as (_, signer, _):
        initial = signer.supplier.current()
        await signer.supplier.refresh()
        assert signer.supplier.current() == initial
        responses[_STATUS] = 503
        with pytest.raises(APIError):
            await signer.supplier.refresh()
        assert signer.supplier.current() == initial
