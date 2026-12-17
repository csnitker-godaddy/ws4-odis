"""Load a presenter identity on the host, outside the OpenShell sandbox."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Literal

import httpx
from ans_fixture import generate
from ans_sdk import DPoPSigner, LogClient, RootKeys
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import BaseModel, Field

from odis_harness.bridge.ans import AnsSigner, CallerArtifacts
from odis_harness.bridge.ans_registration import AnsRegistration

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


_DEMO = Path(__file__).parent
_LOOPBACK = {"127.0.0.1", "::1"}


class _LoopbackHTTP(httpx.AsyncHTTPTransport):
    """The local reference TL serves plain HTTP. Remote logs always use SDK HTTPS."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.host not in _LOOPBACK:
            message = "Plain HTTP is limited to a loopback TL"
            raise ValueError(message)
        request.url = request.url.copy_with(scheme="http")
        return await super().handle_async_request(request)


class Registry(BaseModel, extra="forbid"):
    origin: str = Field(min_length=1)
    url: str
    root_keys: Path | None = None

    def client(self, tl_port: int | None) -> LogClient:
        url = httpx.URL(self.url)
        if tl_port is not None:
            if url.host not in _LOOPBACK:
                message = "--tl-port requires a loopback TL"
                raise ValueError(message)
            url = url.copy_with(port=tl_port)
        if url.scheme == "http" and url.host in _LOOPBACK:
            return LogClient(
                str(url.copy_with(scheme="https")), transport=_LoopbackHTTP(trust_env=False)
            )
        return LogClient(str(url))


class PresenterConfig(BaseModel, extra="forbid"):
    registry: str
    registries: dict[str, Registry]
    identity_certificate: Path
    identity_key: Path
    method_b_profile: Literal[1] = 1


def registration(directory: Path = _DEMO) -> AnsRegistration:
    return AnsRegistration.model_validate_json((directory / "agent-registration.json").read_bytes())


@asynccontextmanager
async def caller_identity(
    directory: Path | None = None, *, tl_port: int | None = None
) -> AsyncIterator[tuple[AnsRegistration, AnsSigner, RootKeys]]:
    """Both modes verify the same caller binding, certificate and signed artifacts."""
    record = registration(directory or _DEMO)
    if directory is None:
        binding = record.binding_for("local")
        fixture = generate(binding)
        dpop = DPoPSigner(fixture.key, fixture.certificate)
        client = LogClient(f"https://{fixture.origin}", transport=fixture.transport())
        origin, pinned = fixture.origin, None
        print("[ANS fixture] Generated a caller identity and a one-entry transparency log")
    else:
        config = PresenterConfig.model_validate_json(
            (directory / "ans-presenter.json").read_bytes()
        )
        binding = record.binding_for(config.registry)
        registry = config.registries.get(config.registry)
        if registry is None:
            message = f"Unknown registry {config.registry!r}"
            raise ValueError(message)
        key = load_pem_private_key((directory / config.identity_key).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            message = "Expected the registered P-256 identity key"
            raise TypeError(message)
        cert = x509.load_pem_x509_certificate(
            (directory / config.identity_certificate).read_bytes()
        )
        dpop = DPoPSigner(key, cert)
        origin = registry.origin
        pinned = (directory / registry.root_keys).read_text() if registry.root_keys else None
        client = registry.client(tl_port)
        print(f"[ANS log] Using existing registration on {origin}")

    async with client:
        roots = await client.get_root_keys() if pinned is None else pinned
        keys = RootKeys(roots, expected_name=origin)
        source = "/root-keys" if pinned is None else "pinned keys"
        print(f"[ANS trust] {origin}  keys from {source}")
        async with CallerArtifacts(client, binding, keys, pinned=pinned is not None) as supplier:
            signer = AnsSigner(binding=binding, dpop=dpop, supplier=supplier)
            token = supplier.current()[1].token
            print(f"[ODIS registration] {record.agent_id} → {binding.ans_name}")
            print(f"[ANS caller] agentId={binding.registration_id}  status={token.status}")
            print("[ODIS Bridge] Verified receipt and status. Refreshing status in the background.")
            yield record, signer, keys
