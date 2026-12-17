"""Local TL mode uses an existing identity and the configured log's public keys."""

import asyncio
import base64
import hashlib
import json
import sys
import time
from types import SimpleNamespace
from uuid import uuid4

import cbor2
import httpx
import jwt
import pytest
from ans_config import PresenterConfig, local_identity
from ans_demo import main
from ans_fixture import _certificate, _sign1, partner_fixtures
from ans_partner import Partner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from structlog.testing import capture_logs

from odis_harness.bridge import ans, ans_status
from odis_harness.bridge.ans_log import STATUS_TYPE, inclusion_root
from odis_harness.bridge.ans_status import AnsIdentity
from odis_harness.paths import repo_root

PARTNER_URL = partner_fixtures()["east"].url
_DEMO = repo_root() / "examples" / "openshell-gated-agent"
pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_HOST = "registered.example.test"
_NAME = f"ans://v2.3.0.{_HOST}"
_ID = "2b7cb64f-8e01-4550-9dfa-cbbfa64decc6"
_HISTORY = "/v1/log/checkpoint/history?fromSize=3&toSize=3&limit=1"
_RECEIPT = f"/v1/agents/{_ID}/receipt"
_STATUS = f"/v1/agents/{_ID}/status-token"


def _registration(directory, san, *, status="ACTIVE", age=0):
    record = json.loads((_DEMO / "agent-registration.json").read_text())
    binding = record["extensions"]["ans-v1"]["bindings"][0]
    binding.update(registration_id=_ID, ans_name=_NAME)
    (directory / "agent-registration.json").write_text(json.dumps(record))
    (directory / "ans-presenter.json").write_bytes((_DEMO / "ans-presenter.json").read_bytes())
    key, cert = _certificate(san)
    (directory / "identity.pem").write_bytes(cert.public_bytes(Encoding.PEM))
    (directory / "identity.key").write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    log = ec.generate_private_key(ec.SECP256R1())
    spki = log.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).digest()[:4]
    encoded = base64.b64encode(b"\x02" + spki).decode()
    (directory / "root-keys.txt").write_text(f"ans-demo+{kid.hex()}+{encoded}\n")

    event = {
        "raId": "ans-ra-local",
        "agent": {"host": _HOST, "version": "2.3.0"},
        "ansId": _ID,
        "ansName": _NAME,
    }
    leaf = json.dumps({"payload": {"producer": {"event": event}}}).encode()
    # Index 2 in a three-leaf tree has a single sibling to its left.
    sibling = hashlib.sha256(b"left subtree").digest()
    root = hashlib.sha256(b"\x01" + sibling + hashlib.sha256(b"\x00" + leaf).digest()).digest()
    body = b"ans-demo\n3\n" + base64.b64encode(root) + b"\n"
    signature = log.sign(body, ec.ECDSA(hashes.SHA256()))
    checkpoint = {
        "checkpointText": body.decode("ascii"),
        "signatures": [
            {
                "signerName": "ans-demo",
                "signatureType": "c2sp",
                "rawSignature": base64.b64encode(kid + signature).decode("ascii"),
                "valid": True,
            }
        ],
    }
    now = int(time.time())
    token = {
        1: _ID,
        2: status,
        3: now - age,
        4: now - age + 300,
        5: _NAME,
        6: [{1: cert.fingerprint(hashes.SHA256()), 2: "X509-OV-CLIENT"}],
    }
    responses = {
        "/root-keys": (directory / "root-keys.txt").read_bytes(),
        _HISTORY: json.dumps({"checkpoints": [checkpoint]}).encode(),
        _STATUS: _sign1(log, cbor2.dumps(token), {3: STATUS_TYPE}),
        _RECEIPT: _sign1(
            log, leaf, {395: 1, 15: {1: "ans-demo", 6: now}}, {396: {-1: 3, -2: 2, -3: [sibling]}}
        ),
    }
    return responses, log, token


def _reseal(responses, log, change):
    """Rebuild the receipt and its signed checkpoint after changing the sealed event."""
    tag = cbor2.loads(responses[_RECEIPT])
    envelope = json.loads(tag.value[2])
    change(envelope["payload"]["producer"]["event"])
    leaf = json.dumps(envelope).encode()
    sibling = hashlib.sha256(b"left subtree").digest()
    root = hashlib.sha256(b"\x01" + sibling + hashlib.sha256(b"\x00" + leaf).digest()).digest()
    body = b"ans-demo\n3\n" + base64.b64encode(root) + b"\n"
    spki = log.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).digest()[:4]
    signature = kid + log.sign(body, ec.ECDSA(hashes.SHA256()))
    history = json.loads(responses[_HISTORY])
    history["checkpoints"][0].update(checkpointText=body.decode("ascii"))
    signed = base64.b64encode(signature).decode()
    history["checkpoints"][0]["signatures"][0]["rawSignature"] = signed
    responses[_HISTORY] = json.dumps(history).encode()
    now = int(time.time())
    responses[_RECEIPT] = _sign1(
        log, leaf, {395: 1, 15: {1: "ans-demo", 6: now}}, {396: {-1: 3, -2: 2, -3: [sibling]}}
    )


def _serve(monkeypatch, responses, refreshed=None, *, port=18081):
    paths = []

    async def handle(self, request):
        assert request.method == "GET"
        assert request.url.host == "127.0.0.1"
        assert request.url.port == port
        assert "authorization" not in request.headers
        assert not request.content
        if refreshed is not None and request.url.path == _STATUS and _STATUS in paths:
            refreshed.set()
        path = request.url.raw_path.decode("ascii")
        paths.append(path)
        value = responses[path]
        if isinstance(value, int):
            return httpx.Response(value, request=request)
        return httpx.Response(200, content=value, request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    return paths


async def test_selected_registry_drives_binding_and_host_settings(tmp_path, monkeypatch):
    responses, _, _ = _registration(tmp_path, x509.DNSName(_HOST))
    record_file = tmp_path / "agent-registration.json"
    record = json.loads(record_file.read_text())
    bindings = record["extensions"]["ans-v1"]["bindings"]
    bindings.insert(0, {**bindings[0], "registry": "other", "registration_id": str(uuid4())})
    record_file.write_text(json.dumps(record))
    config_file = tmp_path / "ans-presenter.json"
    config = json.loads(config_file.read_text())
    config["method_b_profile"] = 2
    config["registries"]["local"].update(url="http://127.0.0.1:18091", root_keys="pinned.txt")
    (tmp_path / "root-keys.txt").rename(tmp_path / "pinned.txt")
    config_file.write_text(json.dumps(config))
    paths = _serve(monkeypatch, responses, port=18091)
    async with local_identity(tmp_path) as (resolved, signer, _):
        assert "/root-keys" not in paths
        assert signer.profile == 2
        assert signer.evidence.binding == resolved.binding_for("local")


@pytest.mark.parametrize("profile", [1, 2])
async def test_registered_identity_round_trip(tmp_path, profile, capsys, monkeypatch):
    san = x509.UniformResourceIdentifier(_NAME) if profile == 1 else x509.DNSName(_HOST)
    responses, _, _ = _registration(tmp_path, san)
    paths = _serve(monkeypatch, responses)
    async with local_identity(tmp_path, profile=profile) as (record, signer, log):
        assert log.origin == "ans-demo"
        assert signer.evidence.binding == record.binding_for("local")
        request = httpx.Request(
            "POST", PARTNER_URL, json={"issue_key": "APF-123", "fields": {"labels": ["one"]}}
        )
        signer.sign(request)
        claims = jwt.decode(request.headers["dpop"], signer.key.public_key(), algorithms=["ES256"])
        assert claims["ans_profile"] == profile
        assert ("ans_status_digest" in claims) == (profile == 2)
        assert ("ans_agent_id" in claims) == (profile == 2)
        for path, header in [(_STATUS, "X-ANS-Status-Token"), (_RECEIPT, "X-SCITT-Receipt")]:
            assert base64.b64decode(request.headers[header]) == responses[path]
        partner = Partner(
            signer.evidence.binding, log, url=PARTNER_URL, headers={}, profile=profile
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
            assert (await client.send(request)).status_code == 200
    assert paths == ["/root-keys", _STATUS, _RECEIPT, _HISTORY]
    with pytest.raises(ValueError, match="validity"):
        signer.sign(httpx.Request("POST", PARTNER_URL))
    assert _NAME in capsys.readouterr().out


@pytest.mark.parametrize(
    ("problem", "reason"),
    [
        ("path", "does not match the TL checkpoint"),
        ("checkpoint", "checkpoint signature"),
        ("pin", "key ID"),
        ("certificate", "certificate mismatch"),
        ("status", "eligible status"),
        ("id", "registration"),
        ("name", "registration"),
        ("origin", "origin"),
    ],
)
async def test_untrusted_local_evidence_stops_before_signing(
    tmp_path, problem, reason, monkeypatch
):
    status = "REVOKED" if problem == "status" else "ACTIVE"
    responses, _, _ = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME), status=status)
    if problem == "path":
        # Only the unprotected proof changes. The signature on the leaf still verifies.
        tag = cbor2.loads(responses[_RECEIPT])
        protected, _, payload, signature = tag.value
        proof = {396: {-1: 3, -2: 2, -3: [bytes(32)]}}
        responses[_RECEIPT] = cbor2.dumps(cbor2.CBORTag(18, [protected, proof, payload, signature]))
    elif problem == "checkpoint":
        # The untrusted response still says valid=True.
        responses[_HISTORY] = responses[_HISTORY].replace(rb"\n3\n", rb"\n4\n")
    elif problem == "pin":
        keys = tmp_path / "root-keys.txt"
        name, _, encoded = keys.read_text().split("+", 2)
        responses["/root-keys"] = f"{name}+invalid+{encoded}".encode()
    elif problem == "certificate":
        _, other = _certificate(x509.UniformResourceIdentifier(_NAME))
        (tmp_path / "identity.pem").write_bytes(other.public_bytes(Encoding.PEM))
    elif problem == "id":
        other_id = str(uuid4())
        record = tmp_path / "agent-registration.json"
        record.write_text(record.read_text().replace(_ID, other_id))
        responses = {path.replace(_ID, other_id): value for path, value in responses.items()}
    elif problem == "name":
        record = tmp_path / "agent-registration.json"
        record.write_text(record.read_text().replace(_NAME, "ans://different.example.test"))
    elif problem == "origin":
        config = tmp_path / "ans-presenter.json"
        config.write_text(config.read_text().replace("ans-demo", "different-origin"))
    _serve(monkeypatch, responses)
    with pytest.raises(ValueError, match=reason):
        async with local_identity(tmp_path):
            pytest.fail("accepted invalid evidence")


@pytest.mark.parametrize(
    ("profile", "san", "reason"),
    [
        (1, x509.DNSName(_HOST), "URI SAN"),
        (1, x509.UniformResourceIdentifier(f"ans://v2.3.1.{_HOST}"), "URI SAN"),
        (2, x509.UniformResourceIdentifier(_NAME), "DNS SAN"),
    ],
)
async def test_registration_must_match_the_configured_profile(
    tmp_path, profile, san, reason, monkeypatch
):
    responses, _, _ = _registration(tmp_path, san)
    _serve(monkeypatch, responses)
    with pytest.raises(ValueError, match=reason):
        async with local_identity(tmp_path, profile=profile):
            pytest.fail("accepted an incompatible certificate")


@pytest.mark.parametrize("code", [410, 503, None])
async def test_live_mode_never_substitutes_generated_evidence(tmp_path, code, monkeypatch, capsys):
    _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))

    async def unavailable(self, request, **kwargs):
        assert request.url == "http://127.0.0.1:18081/root-keys"
        if code is None:
            message = "TL unavailable"
            raise httpx.ConnectError(message, request=request)
        return httpx.Response(code, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", unavailable)
    monkeypatch.setattr(sys, "argv", ["ans_demo.py", "--local-tl", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        await main()
    assert stopped.value.code == 2
    output = capsys.readouterr()
    assert "ANS fixture" not in output.out
    assert ("TL unavailable" if code is None else f"HTTP {code}") in output.err


async def test_background_refresh_replaces_only_status_and_signs_its_digest(tmp_path, monkeypatch):
    # The initial token is already past its midpoint when the presenter starts.
    responses, key, claims = _registration(tmp_path, x509.DNSName(_HOST), age=160)
    refreshed = asyncio.Event()
    paths = _serve(monkeypatch, responses, refreshed)
    async with local_identity(tmp_path, profile=2) as (_, signer, log):
        initial = signer.evidence
        now = int(time.time())
        token = _sign1(key, cbor2.dumps({**claims, 3: now, 4: now + 300}), {3: STATUS_TYPE})
        responses[_STATUS] = token
        await asyncio.wait_for(refreshed.wait(), timeout=2)
        assert initial.status != signer.evidence.status == token
        assert initial.expires_at < signer.evidence.expires_at
        assert initial.receipt == signer.evidence.receipt
        request = httpx.Request(
            "POST", PARTNER_URL, json={"issue_key": "APF-123", "fields": {"labels": ["two"]}}
        )
        signer.sign(request)
        assert base64.b64decode(request.headers["X-ANS-Status-Token"]) == token
        partner = Partner(signer.evidence.binding, log, url=PARTNER_URL, headers={})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=partner.app)) as client:
            assert (await client.send(request)).status_code == 200
    assert paths == ["/root-keys", _STATUS, _RECEIPT, _HISTORY, _STATUS]


@pytest.mark.parametrize("problem", ["gone", "revoked", "removed", "rollback", "signature"])
async def test_withdrawal_stops_signing_even_with_time_left(tmp_path, monkeypatch, problem):
    responses, key, claims = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME), age=160)
    refreshed = asyncio.Event()
    _serve(monkeypatch, responses, refreshed)
    async with local_identity(tmp_path) as (_, signer, _):
        if problem == "gone":
            responses[_STATUS] = 410
        elif problem == "signature":
            responses[_STATUS] = responses[_STATUS][:-1]
        else:
            changes = {
                "revoked": {2: "REVOKED"},
                "removed": {6: []},
                "rollback": {3: claims[3] - 1},
            }
            responses[_STATUS] = _sign1(
                key, cbor2.dumps({**claims, **changes[problem]}), {3: STATUS_TYPE}
            )
        await asyncio.wait_for(refreshed.wait(), timeout=2)
        assert signer.evidence.current(int(time.time()))
        request = httpx.Request("POST", PARTNER_URL)
        with pytest.raises(ValueError, match="validity"):
            signer.sign(request)
        assert "dpop" not in request.headers


@pytest.mark.parametrize("reply", ["unavailable", "reused"])
async def test_cached_token_or_transient_failure_cannot_extend_expiry(tmp_path, monkeypatch, reply):
    responses, key, claims = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME), age=160)
    refreshed = asyncio.Event()
    _serve(monkeypatch, responses, refreshed)
    async with local_identity(tmp_path) as (_, signer, _):
        if reply == "unavailable":
            responses[_STATUS] = 503
        await asyncio.wait_for(refreshed.wait(), timeout=2)
        signer.sign(httpx.Request("POST", PARTNER_URL))
        expires = signer.evidence.expires_at
        monkeypatch.setattr(ans, "time", SimpleNamespace(time=lambda: expires))
        with pytest.raises(ValueError, match="validity"):
            signer.sign(httpx.Request("POST", PARTNER_URL))
        now = int(time.time())
        responses[_STATUS] = _sign1(
            key, cbor2.dumps({**claims, 3: now, 4: now + 300}), {3: STATUS_TYPE}
        )
        refreshed.clear()
        await asyncio.wait_for(refreshed.wait(), timeout=3)
        assert signer.evidence.expires_at > expires
        signer.sign(httpx.Request("POST", PARTNER_URL))


@pytest.mark.parametrize("problem", ["absent", "duplicate", "other", "expired", "suspended"])
async def test_registration_must_select_one_current_binding(tmp_path, monkeypatch, problem):
    responses, _, _ = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    paths = _serve(monkeypatch, responses)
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
        async with local_identity(tmp_path):
            pytest.fail("accepted an unusable registration")
    assert not paths


@pytest.mark.parametrize(("size", "index", "path"), [(3, 3, []), (2, 0, []), (1, 0, [bytes(32)])])
def test_reject_invalid_receipt_path(size, index, path):
    with pytest.raises(ValueError, match="receipt"):
        inclusion_root(b"leaf", size, index, path)


async def test_status_rotation_uses_new_root_and_keeps_old_receipt(tmp_path, monkeypatch):
    responses, _, claims = _registration(tmp_path, x509.DNSName(_HOST), age=160)
    refreshed = asyncio.Event()
    paths = _serve(monkeypatch, responses, refreshed)
    async with local_identity(tmp_path, profile=2) as (_, signer, log):
        old = signer.evidence
        new = ec.generate_private_key(ec.SECP256R1())
        spki = new.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        kid = hashlib.sha256(spki).hexdigest()[:8]
        responses["/root-keys"] = f"ans-demo+{kid}+".encode() + base64.b64encode(spki)
        now = int(time.time())
        responses[_STATUS] = _sign1(
            new, cbor2.dumps({**claims, 3: now, 4: now + 300}), {3: STATUS_TYPE}
        )
        await asyncio.wait_for(refreshed.wait(), timeout=2)
        assert signer.evidence.receipt == old.receipt
        assert signer.evidence.status == responses[_STATUS]
        assert paths.count("/root-keys") == 2
        assert (
            await log.verify_snapshot(
                binding=old.binding,
                receipt=old.receipt,
                token=old.status,
                certificate=old.certificate,
            )
            == old
        )


async def test_checkpoint_text_may_carry_its_signature_lines(tmp_path, monkeypatch):
    # Some logs return the whole signed note in `checkpointText`: the three body
    # lines, a blank line, then one line per signature. The body is still what
    # was signed, so the receipt must verify exactly as it does for a bare body.
    responses, _, _ = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    history = json.loads(responses[_HISTORY])
    checkpoint = history["checkpoints"][0]
    body = checkpoint["checkpointText"]
    checkpoint["checkpointText"] = (
        body + "\n" + "".join(f"— ans-demo {s['rawSignature']}\n" for s in checkpoint["signatures"])
    )
    responses[_HISTORY] = json.dumps(history).encode()
    _serve(monkeypatch, responses)
    async with local_identity(tmp_path) as (_, signer, _):
        assert signer.evidence.binding.ans_name == _NAME


@pytest.mark.parametrize("version", ["2.3.0", "v2.3.0"])
async def test_sealed_event_version_may_be_bare_or_v_prefixed(tmp_path, monkeypatch, version):
    # The V2 response schema: "Sealed events use both bare and v-prefixed versions".
    responses, key, _ = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    _reseal(responses, key, lambda event: event["agent"].update(version=version))
    _serve(monkeypatch, responses)
    async with local_identity(tmp_path) as (_, signer, _):
        assert signer.evidence.binding.ans_name == _NAME


async def test_event_name_must_still_match_its_own_host_and_version(tmp_path, monkeypatch):
    responses, key, _ = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    _reseal(responses, key, lambda event: event["agent"].update(version="9.9.9"))
    _serve(monkeypatch, responses)
    with pytest.raises(ValueError, match="mismatch"):
        async with local_identity(tmp_path):
            pass


@pytest.mark.parametrize("status", ["WARNING", "DEPRECATED"])
async def test_caller_statuses_ans6_accepts_are_usable(tmp_path, monkeypatch, status):
    # ANS-6 section 4.4 step 8: "Accept only ACTIVE, WARNING or DEPRECATED".
    responses, _, _ = _registration(
        tmp_path, x509.UniformResourceIdentifier(_NAME), status=status
    )
    _serve(monkeypatch, responses)
    async with local_identity(tmp_path) as (_, signer, _):
        signer.sign(httpx.Request("POST", PARTNER_URL))


async def test_status_older_than_the_declared_limit_is_not_signed_on(tmp_path, monkeypatch):
    # A one-hour token outlives the 300 seconds ODIS allows a revocation to take
    # effect, so an unreachable log must stop signing at the declared limit.
    responses, key, claims = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    now = int(time.time())
    responses[_STATUS] = _sign1(
        key, cbor2.dumps({**claims, 3: now, 4: now + 3600}), {3: STATUS_TYPE}
    )
    _serve(monkeypatch, responses)
    config = tmp_path / "ans-presenter.json"
    config.write_text(json.dumps({**json.loads(config.read_text()), "max_status_age": 240}))
    async with local_identity(tmp_path) as (_, signer, _):
        responses[_STATUS] = 503
        monkeypatch.setattr(ans, "time", SimpleNamespace(time=lambda: now + 239))
        signer.sign(httpx.Request("POST", PARTNER_URL))
        monkeypatch.setattr(ans, "time", SimpleNamespace(time=lambda: now + 241))
        request = httpx.Request("POST", PARTNER_URL)
        with pytest.raises(ValueError, match="validity"):
            signer.sign(request)
        assert "dpop" not in request.headers


async def test_refresh_keeps_status_inside_the_declared_limit(tmp_path, monkeypatch):
    # With a limit, the refresh runs at half the limit, not half the token's lifetime.
    responses, key, claims = _registration(tmp_path, x509.UniformResourceIdentifier(_NAME))
    now = int(time.time())
    responses[_STATUS] = _sign1(
        key, cbor2.dumps({**claims, 3: now - 3, 4: now + 3600}), {3: STATUS_TYPE}
    )
    refreshed = asyncio.Event()
    _serve(monkeypatch, responses, refreshed)
    config = tmp_path / "ans-presenter.json"
    config.write_text(json.dumps({**json.loads(config.read_text()), "max_status_age": 4}))
    async with local_identity(tmp_path) as (_, signer, _):
        fresh = int(time.time())
        responses[_STATUS] = _sign1(
            key, cbor2.dumps({**claims, 3: fresh, 4: fresh + 3600}), {3: STATUS_TYPE}
        )
        await asyncio.wait_for(refreshed.wait(), timeout=3)
        await asyncio.sleep(0.2)
        assert signer.evidence.issued_at == fresh


@pytest.mark.parametrize("limit", [0, -1, 301, True, "240"])
def test_declared_status_age_must_fit_the_odis_revocation_bound(limit):
    with pytest.raises(ValueError, match="max_status_age"):
        PresenterConfig.model_validate(
            {**json.loads((_DEMO / "ans-presenter.json").read_text()), "max_status_age": limit}
        )


def test_shipped_presenter_config_bounds_the_caller_status_age():
    # Threat row H1: the shipped demonstration stops signing 240 s after the last status.
    config = PresenterConfig.model_validate_json((_DEMO / "ans-presenter.json").read_bytes())
    assert config.max_status_age == 240


async def test_deprecated_caller_status_is_logged_as_a_migration_signal(tmp_path, monkeypatch):
    # ANS-6 section 8.1: DEPRECATED is usable but carries a migration signal.
    responses, _, _ = _registration(
        tmp_path, x509.UniformResourceIdentifier(_NAME), status="DEPRECATED"
    )
    _serve(monkeypatch, responses)
    with capture_logs() as logs:
        async with local_identity(tmp_path) as (_, signer, _):
            signer.sign(httpx.Request("POST", PARTNER_URL))
    deprecated = [entry for entry in logs if entry["event"] == "ans.status.deprecated"]
    assert deprecated
    assert deprecated[0]["role"] == "caller"
    assert deprecated[0]["registration_id"] == _ID
    assert deprecated[0]["ans_name"] == _NAME


async def test_refresh_retries_within_seconds_once_status_is_past_its_limit(monkeypatch):
    # Review item 4: the log keeps serving a token already older than the limit.
    now = 1_000_000.0
    monkeypatch.setattr(ans_status, "time", SimpleNamespace(time=lambda: now))
    evidence = SimpleNamespace(
        issued_at=now - 50, expires_at=now + 3600, status=b"same", certificate=None, receipt=None
    )
    signer = SimpleNamespace(evidence=evidence, withdraw=lambda: None)

    async def get(_path):
        return b"token"

    async def verify_snapshot(**_):
        return evidence

    log = SimpleNamespace(get=get, verify_snapshot=verify_snapshot)
    identity = AnsIdentity(log=log, binding=None, profile=2, max_status_age=30)
    sleeps = []

    async def sleep(delay):
        sleeps.append(delay)
        if len(sleeps) > 10:
            raise asyncio.CancelledError

    monkeypatch.setattr(ans_status.asyncio, "sleep", sleep)
    with pytest.raises(asyncio.CancelledError):
        await identity._maintain(signer, "/status")  # noqa: SLF001 - the loop is the subject
    assert max(sleeps) <= 5
    assert sleeps[-1] > 0
