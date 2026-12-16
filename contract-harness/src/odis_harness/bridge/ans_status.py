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
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS, TrustedLog, receipt_tree_size

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec

    from odis_harness.bridge.ans_registration import AnsBinding

_LOG = structlog.get_logger(__name__)


@dataclass(frozen=True, kw_only=True)
class AnsLogClient:
    """One configured ANS identity and its independently pinned log."""

    client: httpx.AsyncClient
    binding: AnsBinding
    ra_id: str
    pinned_keys: str
    profile: int

    async def _get(self, path: str) -> bytes:
        response = await self.client.get(path, follow_redirects=False)
        return response.raise_for_status().content

    @asynccontextmanager
    async def presenting(
        self, key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate
    ) -> AsyncIterator[tuple[AnsSigner, TrustedLog]]:
        path = f"/v1/agents/{self.binding.registration_id}"
        status_path = f"{path}/status-token"
        token = await self._get(status_path)
        receipt = await self._get(f"{path}/receipt")
        size = receipt_tree_size(receipt)
        history = await self._get(
            f"/v1/log/checkpoint/history?fromSize={size}&toSize={size}&limit=1"
        )
        log = TrustedLog.from_history(self.pinned_keys, history, ra_id=self.ra_id)
        evidence = log.verify_snapshot(
            binding=self.binding,
            certificate=certificate,
            receipt=receipt,
            token=token,
            profile=self.profile,
        )
        signer = AnsSigner(key=key, evidence=evidence, profile=self.profile)
        async with asyncio.TaskGroup() as tasks:
            refresh = tasks.create_task(self._maintain(signer, log, status_path))
            try:
                yield signer, log
            finally:
                signer.withdraw()
                refresh.cancel()

    async def _maintain(self, signer: AnsSigner, log: TrustedLog, path: str) -> None:
        """Rotate status only. The receipt proves inclusion for this registration."""
        delay = 0.0
        while True:
            current = signer.evidence
            midpoint = (current.issued_at + current.expires_at) / 2
            await asyncio.sleep(max(delay, midpoint - time.time()))
            try:
                token = await self._get(path)
                updated = log.verify_snapshot(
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
