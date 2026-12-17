"""TL root discovery, refresh and isolation between operator-configured registries."""

import asyncio
import base64
import json
import time
from contextlib import AsyncExitStack
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import cbor2
import httpx
import pytest
from ans_config import Registry, TrustConfig
from ans_fixture import Loopback, _sign1, badge_record, fixture_dns, generate, partner_fixtures
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route
from structlog.testing import capture_logs

from odis_harness.bridge import ans_log
from odis_harness.bridge.ans import evidence_headers
from odis_harness.bridge.ans_log import STATUS_TYPE, TrustedLog, key_id
from odis_harness.bridge.ans_registration import AnsBinding
from odis_harness.mcp_forwarder.transports import free_loopback_port, serving_http

pytestmark = pytest.mark.enable_socket  # asyncio uses a local socket pair.
_TL = "tl.example.test"
_REGISTRY = Registry(origin=_TL, url=f"https://{_TL}")


def _key():
    return ec.generate_private_key(ec.SECP256R1()).public_key()


def _line(key):
    spki = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return f"{_TL}+{key_id(key).hex()}+{base64.b64encode(spki).decode()}\n"


@pytest.mark.parametrize(
    "url",
    [
        "http://tl.example.test",
        "https://user@tl.example.test",
        "https://tl.example.test/path",
        "https://tl.example.test/?other",
        "https://tl.example.test/#other",
    ],
)
async def test_untrusted_tl_url_fails_before_any_fetch(url, tmp_path):
    registry = Registry(origin=_TL, url=url)
    transport = httpx.MockTransport(lambda _: pytest.fail("unexpected TL lookup"))
    with pytest.raises(ValueError, match="HTTPS TL"):
        async with registry.open("remote", tmp_path, transport=transport):
            pytest.fail("accepted a non-origin URL")


async def test_concurrent_rotation_preserves_old_keys_and_limits_refreshes(tmp_path, monkeypatch):
    first, second, third, fourth = _key(), _key(), _key(), _key()
    responses = [_line(first) + _line(second), _line(third), _line(fourth)]
    clock = SimpleNamespace(monotonic=lambda: 0)
    monkeypatch.setattr(ans_log, "time", clock)

    async def serve(request):
        assert str(request.url) == f"https://{_TL}/root-keys"
        await asyncio.sleep(0)
        return httpx.Response(200, text=responses.pop(0))

    async with _REGISTRY.open("remote", tmp_path, transport=httpx.MockTransport(serve)) as log:
        assert await log.key(key_id(second)) == second
        assert len(responses) == 2
        assert await asyncio.gather(*(log.key(key_id(third)) for _ in range(6))) == [third] * 6
        assert await log.key(key_id(first)) == first
        assert len(responses) == 1
        with pytest.raises(ValueError, match="Unknown"):
            await log.key(key_id(fourth))
        assert len(responses) == 1
        clock.monotonic = lambda: 301
        assert await log.key(key_id(fourth)) == fourth
        assert await log.key(key_id(second)) == second
        assert not responses


@pytest.mark.parametrize("failure", ["outage", "redirect", "bad-origin", "collision", "empty"])
async def test_invalid_refresh_cannot_replace_any_cached_key(tmp_path, monkeypatch, failure):
    original, other = _key(), _key()
    paths = []

    def serve(request):
        paths.append(str(request.url))
        if len(paths) == 1:
            return httpx.Response(200, text=_line(original))
        if failure == "outage":
            message = "TL unavailable"
            raise httpx.ConnectError(message, request=request)
        if failure == "redirect":
            return httpx.Response(302, headers={"Location": "https://untrusted.example/"})
        if failure == "bad-origin":
            return httpx.Response(200, text=_line(other).replace(_TL, "foreign.example"))
        if failure == "collision":
            # Exercise a four-byte ID collision without searching for one.
            monkeypatch.setattr(ans_log, "key_id", lambda _: key_id(original))
            line = _line(other).replace(key_id(other).hex(), key_id(original).hex())
            return httpx.Response(200, text=line)
        return httpx.Response(200, text="")

    async with _REGISTRY.open("remote", tmp_path, transport=httpx.MockTransport(serve)) as log:
        for kid in [key_id(other), b"next"]:
            with pytest.raises(ValueError, match="Unknown"):
                await log.key(kid)
        assert await log.key(key_id(original)) == original
    assert paths == [f"https://{_TL}/root-keys"] * 2


async def test_static_pins_never_accept_network_additions(tmp_path):
    pinned = _key()
    (tmp_path / "pins.txt").write_text(_line(pinned))
    registry = Registry(origin=_TL, url=f"https://{_TL}", root_keys="pins.txt")
    transport = httpx.MockTransport(lambda _: pytest.fail("unexpected TL lookup"))
    async with registry.open("remote", tmp_path, transport=transport) as log:
        assert await log.key(key_id(pinned)) == pinned
        with pytest.raises(ValueError, match="Unknown"):
            await log.key(key_id(_key()))


@pytest.mark.parametrize("issuer", ["east-log", "west-log"])
async def test_partner_trust_needs_no_partner_directory_or_registration_lookups(tmp_path, issuer):
    config = TrustConfig.load()
    assert not config.pins
    host = "quotes.example.test"
    binding = AnsBinding(registry=issuer, ans_name=f"ans://v1.0.0.{host}", registration_id=uuid4())
    fixtures = {name: generate(binding, log.origin) for name, log in config.registries.items()}
    requests = []

    def transport(fixture):
        def serve(request):
            requests.append(str(request.url))
            return httpx.Response(200, content=fixture.responses[request.url.raw_path.decode()])

        return httpx.MockTransport(serve)

    transports = {name: transport(fix) for name, fix in fixtures.items()}
    async with AsyncExitStack() as stack:
        logs = await config.open_logs(stack, tmp_path, transports=transports)
        port = free_loopback_port()
        url = f"https://{host}:{port}/quote"
        peer = config.peer(url, logs)
        assert peer.expected is None
        assert peer.logs is config.peer(url + "/other", logs).logs
        assert requests == [
            "https://tl.east.example.test/root-keys",
            "https://tl.east.example.test/v1/log/checkpoint/history?order=DESC&limit=10",
            "https://tl.west.example.test/root-keys",
            "https://tl.west.example.test/v1/log/checkpoint/history?order=DESC&limit=10",
        ]
        assert not list(tmp_path.iterdir())
        requests.clear()
        fixture = fixtures[issuer]
        path = f"/v1/agents/{binding.registration_id}"
        headers = evidence_headers(
            fixture.responses[f"{path}/receipt"], fixture.responses[f"{path}/status-token"]
        )
        for instance in fixtures.values():
            instance.responses.clear()

        async def serve_partner(request):
            assert request.method == "HEAD"
            return Response(headers=headers)

        pem = tmp_path / "server.pem"
        app = Starlette(routes=[Route("/quote", serve_partner, methods=["HEAD"])])
        # The host's own DNS names its registration; the Bridge keeps no directory of it.
        record = badge_record(binding, config.registries[issuer].url)
        resolve = fixture_dns({host: [record]})
        peer = replace(peer, tls=fixture.partner_tls(pem), network=Loopback(), resolve_txt=resolve)
        async with (
            serving_http(app, port=port, ssl_certfile=str(pem)),
            peer.connect() as (identity, _),
        ):
            assert identity == binding
        assert not requests


async def test_only_authenticated_receipts_can_trigger_a_historical_checkpoint_lookup(tmp_path):
    binding = partner_fixtures()["east"].binding
    fixture = generate(binding, _TL)
    path = f"/v1/agents/{binding.registration_id}"
    receipt = fixture.responses[f"{path}/receipt"]
    token = fixture.responses[f"{path}/status-token"]
    paths = []

    def serve(request):
        paths.append(request.url.path)
        return httpx.Response(200, content=fixture.responses[request.url.raw_path.decode()])

    async with _REGISTRY.open("test", tmp_path, transport=httpx.MockTransport(serve)) as log:
        args = {"certificate": fixture.server, "host": "jira.east.example.test", "token": token}
        altered = receipt[:-1] + bytes([receipt[-1] ^ 1])
        with pytest.raises(InvalidSignature):
            await log.verify_server(receipt=altered, **args)
        assert paths == ["/root-keys"]
        for _ in range(2):
            verified = await log.verify_server(receipt=receipt, **args)
            assert verified.registration_id == binding.registration_id
        assert paths == ["/root-keys", "/v1/log/checkpoint/history"]


async def test_receipt_without_issuer_requires_a_unique_cached_key(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    receipt = _sign1(key, b"leaf", {395: 1})
    policy = Registry(origin="other.test", url="https://other.test", root_keys="other.txt")
    (tmp_path / "other.txt").write_text(_line(key.public_key()).replace(_TL, policy.origin))
    (tmp_path / "first.txt").write_text(_line(key.public_key()))
    registry = _REGISTRY.model_copy(update={"root_keys": tmp_path / "first.txt"})
    async with (
        registry.open("first", tmp_path) as log,
        policy.open("other", tmp_path) as other,
    ):
        assert TrustedLog.for_receipt({"first": log}, receipt) is log
        logs = {"first": log, "other": other}
        with pytest.raises(ValueError, match="ambiguous"):
            TrustedLog.for_receipt(logs, receipt)
        named = _sign1(key, b"leaf", {395: 1, 15: {1: policy.origin}})
        assert TrustedLog.for_receipt(logs, named) is other
        unknown = _sign1(key, b"leaf", {395: 1, 15: {1: "untrusted.test"}})
        with pytest.raises(ValueError, match="Unknown"):
            TrustedLog.for_receipt(logs, unknown)


@pytest.mark.parametrize("status", ["ACTIVE", "REVOKED", "expired", "identity-only"])
async def test_rotated_server_token_is_checked_against_the_expected_log(tmp_path, status):
    config = TrustConfig.load()
    destination = partner_fixtures()["east"]
    binding = destination.binding
    registry = config.registries[binding.registry]
    fixture = generate(binding, registry.origin)
    path = f"/v1/agents/{binding.registration_id}"
    receipt = fixture.responses[f"{path}/receipt"]
    token = fixture.responses[f"{path}/status-token"]
    claims = dict(cbor2.loads(cbor2.loads(token).value[2]))
    if status == "expired":
        claims[3] = int(time.time()) - 300
        claims[4] = int(time.time()) - 1
    elif status == "identity-only":
        claims[6], claims[7] = claims[7], []
    else:
        claims[2] = status
    async with registry.open(binding.registry, tmp_path, transport=fixture.transport()) as log:
        new = ec.generate_private_key(ec.SECP256R1())
        line = _line(new.public_key()).replace(_TL, registry.origin)
        fixture.responses["/root-keys"] = line.encode()
        rotated = _sign1(new, cbor2.dumps(claims), {3: STATUS_TYPE})
        args = {
            "receipt": receipt,
            "certificate": fixture.server,
            "host": httpx.URL(destination.url).host,
        }
        if status == "ACTIVE":
            assert await log.verify_server(token=rotated, **args) == binding
            assert await log.verify_server(token=token, **args) == binding
        else:
            with pytest.raises(ValueError, match="eligible status"):
                await log.verify_server(token=rotated, **args)


_LATEST = "/v1/log/checkpoint/history?order=DESC&limit=10"


def _history_with_unverifiable(history, *, keep_valid):
    """A valid checkpoint at size 1, plus one at size 2 whose only entry does not verify.

    Production returned one such checkpoint on 2026-12-16: its C2SP signature was labelled JWS.
    """
    [valid] = json.loads(history)["checkpoints"]
    root = valid["checkpointText"].splitlines()[2]
    bad = {
        "checkpointText": f"{_TL}\n2\n{root}\n",
        "signatures": [{**valid["signatures"][0], "signatureType": "JWS"}],
    }
    checkpoints = [bad, valid] if keep_valid else [bad]
    return json.dumps({"checkpoints": checkpoints}).encode()


@pytest.mark.parametrize("keep_valid", [True, False])
async def test_startup_skips_an_unverifiable_checkpoint_but_needs_one_that_verifies(
    tmp_path, keep_valid
):
    binding = partner_fixtures()["east"].binding
    fixture = generate(binding, _TL)
    history = fixture.responses[_LATEST]
    fixture.responses[_LATEST] = _history_with_unverifiable(history, keep_valid=keep_valid)
    async with _REGISTRY.open("test", tmp_path, transport=fixture.transport()) as log:
        with capture_logs() as logs:
            if keep_valid:
                await log.load_checkpoints()
            else:
                with pytest.raises(ValueError, match="checkpoint"):
                    await log.load_checkpoints()
        assert [e["tree_size"] for e in logs if e["event"] == "ans.checkpoint.skipped"] == ["2"]
        assert list(log._roots) == ([1] if keep_valid else [])  # noqa: SLF001 - the cache is the subject
        # A receipt's own tree size is still refused when its checkpoint does not verify.
        fixture.responses["/v1/log/checkpoint/history?fromSize=2&toSize=2&limit=1"] = (
            _history_with_unverifiable(history, keep_valid=False)
        )
        with pytest.raises(ValueError, match="signature"):
            await log.load_checkpoints(2)
        assert 2 not in log._roots  # noqa: SLF001 - the cache is the subject
