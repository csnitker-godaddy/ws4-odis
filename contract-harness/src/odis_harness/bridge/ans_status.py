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

from odis_harness.bridge.ans import AnsSigner
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec

    from odis_harness.bridge.ans_log import Checkpoint, TrustedLog
    from odis_harness.bridge.ans_registration import AnsBinding

_LOG = structlog.get_logger(__name__)


@dataclass(frozen=True, kw_only=True)
class AnsIdentity:
    """One caller binding in a configured registry."""

    log: TrustedLog
    binding: AnsBinding
    profile: int

    @asynccontextmanager
    async def presenting(
        self, key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate
    ) -> AsyncIterator[tuple[AnsSigner, Checkpoint]]:
        if self.log.registry != self.binding.registry:
            message = "Caller binding belongs to a different registry"
            raise ValueError(message)
        path = f"/v1/agents/{self.binding.registration_id}"
        status_path = f"{path}/status-token"
        token = await self.log.get(status_path)
        receipt = await self.log.get(f"{path}/receipt")
        checkpoint = await self.log.checkpoint(receipt)
        evidence = await checkpoint.verify_snapshot(
            binding=self.binding,
            certificate=certificate,
            receipt=receipt,
            token=token,
            profile=self.profile,
        )
        signer = AnsSigner(key=key, evidence=evidence, profile=self.profile)
        async with asyncio.TaskGroup() as tasks:
            refresh = tasks.create_task(self._maintain(signer, checkpoint, status_path))
            try:
                yield signer, checkpoint
            finally:
                signer.withdraw()
                refresh.cancel()

    async def _maintain(self, signer: AnsSigner, checkpoint: Checkpoint, path: str) -> None:
        """Rotate status only. The receipt proves inclusion for this registration."""
        delay = 0.0
        while True:
            current = signer.evidence
            midpoint = (current.issued_at + current.expires_at) / 2
            await asyncio.sleep(max(delay, midpoint - time.time()))
            try:
                token = await self.log.get(path)
                updated = await checkpoint.verify_snapshot(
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
            remaining = current.expires_at - time.time()
            if remaining > 0:
                delay = min(delay, remaining, max(1.0, remaining / 2))
            _LOG.info(
                "ans.status.retry", delay_seconds=round(delay, 2), expires_at=current.expires_at
            )
