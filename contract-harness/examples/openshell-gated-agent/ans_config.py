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

from odis_harness.bridge.ans_registration import AnsRegistration
from odis_harness.bridge.ans_status import AnsLogClient

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from odis_harness.bridge.ans import AnsSigner
    from odis_harness.bridge.ans_log import TrustedLog


_DEMO = Path(__file__).parent


class Registry(BaseModel, extra="forbid"):
    ra_id: str = Field(min_length=1)
    tl_port: int = Field(strict=True, ge=1, le=65535)
    root_keys: Path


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

    url = f"http://127.0.0.1:{registry.tl_port if tl_port is None else tl_port}"
    print(f"[ANS local TL] Fetching status token, receipt and signed checkpoint from {url}")
    async with httpx.AsyncClient(base_url=url, trust_env=False) as client:
        source = AnsLogClient(
            client=client,
            binding=binding,
            ra_id=registry.ra_id,
            pinned_keys=(directory / registry.root_keys).read_text(),
            profile=config.method_b_profile if profile is None else profile,
        )
        async with source.presenting(key, certificate) as (signer, log):
            print(
                f"[ANS local TL] Verified inclusion in {log.origin} at signed tree size {log.size}"
            )
            ttl = signer.evidence.expires_at - signer.evidence.issued_at
            print(f"[ODIS Bridge] Refreshing status in the background at half the {ttl}s lifetime")
            yield record, signer, log
