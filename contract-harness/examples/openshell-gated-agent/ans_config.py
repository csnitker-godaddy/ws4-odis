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
from odis_harness.bridge.ans_peer import AnsPeer, Unpinned
from odis_harness.bridge.ans_registration import AnsBinding, AnsRegistration
from odis_harness.bridge.ans_status import AnsIdentity

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Mapping
    from contextlib import AsyncExitStack

    from odis_harness.bridge.ans import AnsSigner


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


class TrustConfig(BaseModel, extra="forbid"):
    registries: dict[str, Registry] = Field(min_length=1)
    pins: dict[str, AnsBinding] = Field(default_factory=dict)
    #: Seconds. The partner's status token gets the same bound as the caller's.
    max_status_age: int | None = Field(default=None, strict=True, ge=1, le=300)
    #: For a URL with no pin: see `odis_harness.bridge.ans_peer.Unpinned`.
    unpinned_partners: Unpinned = "badge"

    @classmethod
    def load(cls, directory: Path = _DEMO) -> TrustConfig:
        config = cls.model_validate_json((directory / "ans-trust.json").read_bytes())
        for url, pin in config.pins.items():
            if pin.registry not in config.registries:
                message = f"Untrusted partner registry {pin.registry!r}"
                raise ValueError(message)
            if not url.startswith("https://") or str(httpx.URL(url)) != url:
                message = "Registration pins require canonical HTTPS URLs"
                raise ValueError(message)
        return config

    async def open_logs(
        self,
        stack: AsyncExitStack,
        directory: Path,
        *,
        transports: Mapping[str, httpx.AsyncBaseTransport] | None = None,
    ) -> dict[str, TrustedLog]:
        """Bootstrap shared log keys without looking up any agent."""
        logs = {}
        for alias, registry in self.registries.items():
            transport = transports[alias] if transports is not None else None
            logs[alias] = await stack.enter_async_context(
                registry.open(alias, directory, transport=transport)
            )
            await logs[alias].load_checkpoints()
        return logs

    def peer(self, url: str, logs: Mapping[str, TrustedLog]) -> AnsPeer:
        return AnsPeer(
            url=url,
            logs=logs,
            expected=self.pins.get(str(httpx.URL(url))),
            max_status_age=self.max_status_age,
            unpinned=self.unpinned_partners,
        )


class PresenterConfig(BaseModel, extra="forbid"):
    registry: str
    registries: dict[str, Registry]
    identity_certificate: Path
    identity_key: Path
    method_b_profile: int = Field(strict=True, ge=1, le=2)
    #: Seconds. At most the 300 that ODIS-L3-04 allows a revocation to take effect.
    max_status_age: int | None = Field(default=None, strict=True, ge=1, le=300)


def registration(directory: Path = _DEMO) -> AnsRegistration:
    return AnsRegistration.model_validate_json((directory / "agent-registration.json").read_bytes())


@asynccontextmanager
async def local_identity(
    directory: Path, *, tl_port: int | None = None, profile: int | None = None
) -> AsyncIterator[tuple[AnsRegistration, AnsSigner, TrustedLog]]:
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
            max_status_age=config.max_status_age,
        )
        async with source.presenting(key, certificate) as signer:
            print(f"[ANS local TL] Verified inclusion against {log.origin}'s signed checkpoint")
            ttl = signer.evidence.expires_at - signer.evidence.issued_at
            if config.max_status_age is not None:
                ttl = min(ttl, config.max_status_age)
            print(f"[ODIS Bridge] Refreshing status in the background at half the {ttl}s lifetime")
            yield record, signer, log
