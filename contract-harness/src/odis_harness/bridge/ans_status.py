"""Maintain a registered presenter's ANS evidence off the partner request path."""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING

import httpx
import structlog

from odis_harness.bridge.ans import AnsSigner, check_status_age
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec

    from odis_harness.bridge.ans import AnsEvidence
    from odis_harness.bridge.ans_log import TrustedLog
    from odis_harness.bridge.ans_registration import AnsBinding

_LOG = structlog.get_logger(__name__)
_PAST_DEADLINE_RETRY = 5.0


@dataclass(frozen=True, kw_only=True)
class AnsIdentity:
    """One caller binding in a configured registry."""

    log: TrustedLog
    binding: AnsBinding
    profile: int
    max_status_age: int | None = None

    def __post_init__(self) -> None:
        check_status_age(self.max_status_age)

    def _deadline(self, evidence: AnsEvidence) -> float:
        """When signing on this evidence stops: its expiry, or the declared age if sooner."""
        if self.max_status_age is None:
            return evidence.expires_at
        return min(evidence.expires_at, evidence.issued_at + self.max_status_age)

    @asynccontextmanager
    async def presenting(
        self, key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate
    ) -> AsyncIterator[AnsSigner]:
        if self.log.registry != self.binding.registry:
            message = "Caller binding belongs to a different registry"
            raise ValueError(message)
        path = f"/v1/agents/{self.binding.registration_id}"
        status_path = f"{path}/status-token"
        token = await self.log.get(status_path)
        receipt = await self.log.get(f"{path}/receipt")
        evidence = await self.log.verify_snapshot(
            binding=self.binding,
            certificate=certificate,
            receipt=receipt,
            token=token,
            profile=self.profile,
        )
        signer = AnsSigner(
            key=key, evidence=evidence, profile=self.profile, max_status_age=self.max_status_age
        )
        async with asyncio.TaskGroup() as tasks:
            refresh = tasks.create_task(self._maintain(signer, status_path))
            try:
                yield signer
            finally:
                signer.withdraw()
                refresh.cancel()

    async def _maintain(self, signer: AnsSigner, path: str) -> None:
        """Rotate status only. The receipt proves inclusion for this registration."""
        delay = 0.0
        while True:
            current = signer.evidence
            midpoint = (current.issued_at + self._deadline(current)) / 2
            await asyncio.sleep(max(delay, midpoint - time.time()))
            try:
                token = await self.log.get(path)
                updated = await self.log.verify_snapshot(
                    binding=self.binding,
                    certificate=current.certificate,
                    receipt=current.receipt,
                    token=token,
                    profile=self.profile,
                )
                if updated.issued_at < current.issued_at:
                    message = "ANS status token predates the current token"
                    raise ValueError(message)
            except httpx.HTTPStatusError as exc:
                code = exc.response.status_code
                if code < HTTPStatus.INTERNAL_SERVER_ERROR and code not in {
                    HTTPStatus.TOO_MANY_REQUESTS,
                    HTTPStatus.REQUEST_TIMEOUT,
                }:
                    signer.withdraw()
                    _LOG.warning("ans.status.withdrawn", http_status=code)
                    return
            except httpx.RequestError:
                pass
            except EVIDENCE_ERRORS as exc:
                signer.withdraw()
                _LOG.warning("ans.status.invalid", error=type(exc).__name__)
                return
            else:
                if updated.status != current.status:
                    signer.evidence = updated
                    _LOG.info("ans.status.refreshed", expires_at=updated.expires_at)
                    delay = 1.0
                    continue
            # A TL can reuse the same token through its cache window. Neither a
            # cache hit nor a transient outage extends the signed deadline.
            delay = min(60.0, max(1.0, delay * 2))
            remaining = self._deadline(current) - time.time()
            if remaining > 0:
                delay = min(delay, remaining, max(1.0, remaining / 2))
            else:
                # Signing is already refused; retry soon so it resumes once the log rotates.
                delay = min(delay, _PAST_DEADLINE_RETRY)
            _LOG.info(
                "ans.status.retry", delay_seconds=round(delay, 2), expires_at=current.expires_at
            )
