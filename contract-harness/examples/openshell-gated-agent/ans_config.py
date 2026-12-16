"""Host-side inputs for the OpenShell example's ANS presenter."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import BaseModel, Field

from odis_harness.bridge.ans_log import TrustedLog
from odis_harness.bridge.ans_peer import AnsPeer
from odis_harness.bridge.ans_registration import AnsBinding, AnsRegistration
from odis_harness.bridge.ans_status import AnsIdentity

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Mapping
    from contextlib import AsyncExitStack

    from odis_harness.bridge.ans import AnsSigner
    from odis_harness.bridge.ans_log import Checkpoint


_DEMO = Path(__file__).parent


class Registry(BaseModel, extra="forbid"):
    origin: str = Field(min_length=1)
    url: str
    root_keys: Path | None = None

    @asynccontextmanager
    async def open(
        self, alias: str, directory: Path, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> AsyncIterator[TrustedLog]:
        async with httpx.AsyncClient(
            base_url=self.url, trust_env=False, transport=transport
        ) as client:
            log = TrustedLog(registry=alias, origin=self.origin, client=client)
            pins = (directory / self.root_keys).read_text() if self.root_keys else None
            await log.bootstrap(pins)
            source = str(self.root_keys) if pins else str(client.base_url.join("/root-keys"))
            if transport is not None:
                source = "fixture " + source
            print(f"[ANS trust] {alias} → {self.origin}  keys from {source}")
            yield log


class Destination(BaseModel, extra="forbid"):
    url: str
    binding: AnsBinding


class PartnerConfig(BaseModel, extra="forbid"):
    registries: dict[str, Registry]
    partners: dict[str, Destination] = Field(min_length=1)

    @classmethod
    def load(cls, directory: Path = _DEMO) -> PartnerConfig:
        config = cls.model_validate_json((directory / "ans-partners.json").read_bytes())
        for partner in config.partners.values():
            if partner.binding.registry not in config.registries:
                message = f"Untrusted partner registry {partner.binding.registry!r}"
                raise ValueError(message)
        return config

    async def peers(
        self,
        stack: AsyncExitStack,
        directory: Path,
        names: list[str],
        *,
        transports: Mapping[str, httpx.AsyncBaseTransport] | None = None,
    ) -> dict[str, AnsPeer]:
        """Prepare the Bridge's public trust data before serving tool calls."""
        if not set(names) <= self.partners.keys():
            message = f"Choose a configured partner from {list(self.partners)}"
            raise ValueError(message)
        logs = {}
        for alias, registry in self.registries.items():
            transport = transports[alias] if transports is not None else None
            logs[alias] = await stack.enter_async_context(
                registry.open(alias, directory, transport=transport)
            )
        peers = {}
        for name in names:
            destination = self.partners[name]
            binding = destination.binding
            log = logs[binding.registry]
            receipt = await log.get(f"/v1/agents/{binding.registration_id}/receipt")
            peers[name] = AnsPeer(
                url=destination.url, binding=binding, checkpoint=await log.checkpoint(receipt)
            )
        return peers


class PresenterConfig(BaseModel, extra="forbid"):
    registry: str
    registries: dict[str, Registry]
    identity_certificate: Path
    identity_key: Path
    method_b_profile: int = Field(strict=True, ge=1, le=2)


def registration(directory: Path = _DEMO) -> AnsRegistration:
    return AnsRegistration.model_validate_json((directory / "agent-registration.json").read_bytes())


@asynccontextmanager
async def local_identity(
    directory: Path, *, tl_port: int | None = None, profile: int | None = None
) -> AsyncIterator[tuple[AnsRegistration, AnsSigner, Checkpoint]]:
    record = registration(directory)
    config = PresenterConfig.model_validate_json((directory / "ans-presenter.json").read_bytes())
    binding = record.binding_for(config.registry)
    registry = config.registries[config.registry]
    certificate = x509.load_pem_x509_certificate(
        (directory / config.identity_certificate).read_bytes()
    )
    key = load_pem_private_key((directory / config.identity_key).read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        message = "Expected the registered P-256 identity key"
        raise TypeError(message)

    if tl_port is not None:
        url = httpx.URL(registry.url)
        if url.host not in {"127.0.0.1", "::1"}:
            message = "--tl-port requires a loopback TL"
            raise ValueError(message)
        registry.url = str(url.copy_with(port=tl_port))
    async with registry.open(config.registry, directory) as log:
        print(f"[ANS local TL] Fetching status, receipt and checkpoint from {registry.url}")
        source = AnsIdentity(
            log=log,
            binding=binding,
            profile=config.method_b_profile if profile is None else profile,
        )
        async with source.presenting(key, certificate) as (signer, checkpoint):
            print(f"[ANS local TL] Verified {log.origin} inclusion at tree size {checkpoint.size}")
            ttl = signer.evidence.expires_at - signer.evidence.issued_at
            print(f"[ODIS Bridge] Refreshing status in the background at half the {ttl}s lifetime")
            yield record, signer, checkpoint
