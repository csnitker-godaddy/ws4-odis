"""TL root discovery, refresh and isolation between operator-configured registries."""

import asyncio
import base64
import time
from contextlib import AsyncExitStack
from types import SimpleNamespace

import cbor2
import httpx
import pytest
from ans_config import PartnerConfig, Registry
from ans_fixture import _sign1, generate
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from odis_harness.bridge import ans_log
from odis_harness.bridge.ans_log import STATUS_TYPE, key_id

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


async def test_partner_trust_is_shared_per_log_and_requires_only_public_material(tmp_path):
    config = PartnerConfig.load()
    destination = config.partners["east"]
    config.partners["other_endpoint"] = destination.model_copy(
        update={"url": "https://jira.east.example.test/other"}
    )
    fixtures = {
        dest.binding.registry: generate(
            dest.binding, config.registries[dest.binding.registry].origin
        )
        for dest in (destination, config.partners["west"])
    }
    requests = []

    def transport(fixture):
        def serve(request):
            requests.append(str(request.url))
            return httpx.Response(200, content=fixture.responses[request.url.raw_path.decode()])

        return httpx.MockTransport(serve)

    transports = {name: transport(fix) for name, fix in fixtures.items()}
    async with AsyncExitStack() as stack:
        peers = await config.peers(stack, tmp_path, list(config.partners), transports=transports)
        log = peers["east"].checkpoint.log
        assert log is peers["other_endpoint"].checkpoint.log
        assert log is not peers["west"].checkpoint.log
        assert [url for url in requests if url.endswith("/root-keys")] == [
            "https://tl.east.example.test/root-keys",
            "https://tl.west.example.test/root-keys",
        ]
        assert all("status-token" not in url for url in requests)
        assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("status", ["ACTIVE", "REVOKED", "expired", "identity-only"])
async def test_rotated_server_token_is_checked_against_the_expected_log(tmp_path, status):
    config = PartnerConfig.load()
    destination = config.partners["east"]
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
        checkpoint = await log.checkpoint(receipt)
        new = ec.generate_private_key(ec.SECP256R1())
        line = _line(new.public_key()).replace(_TL, registry.origin)
        fixture.responses["/root-keys"] = line.encode()
        rotated = _sign1(new, cbor2.dumps(claims), {3: STATUS_TYPE})
        args = {
            "binding": binding,
            "receipt": receipt,
            "certificate": fixture.server,
            "host": httpx.URL(destination.url).host,
        }
        if status == "ACTIVE":
            await checkpoint.verify_server(token=rotated, **args)
            await checkpoint.verify_server(token=token, **args)
        else:
            with pytest.raises(ValueError, match="ACTIVE status"):
                await checkpoint.verify_server(token=rotated, **args)
