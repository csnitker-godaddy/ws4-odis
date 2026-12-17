"""Present a registered caller's ANS identity on a final, authorized HTTPS request."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ans_sdk import ANSName, ArtifactSupplier, KeyRefresher, VerificationError
from ans_sdk.errors import UnknownKey
from ans_sdk.verify import check_validity, fingerprint

from odis_harness.bridge.audit import CredentialHandle

if TYPE_CHECKING:
    import httpx
    from ans_sdk import Artifacts, DPoPSigner, LogClient, RootKeys

    from odis_harness.bridge.ans_registration import AnsBinding


class CallerArtifacts(ArtifactSupplier):
    """Refresh trust only from the caller's configured log, outside the request path."""

    def __init__(
        self, log: LogClient, binding: AnsBinding, keys: RootKeys, *, pinned: bool = False
    ) -> None:
        super().__init__(log, binding.registration_id, ANSName.parse(binding.ans_name), keys)
        self._refresher = None if pinned else KeyRefresher(log, keys)

    async def refresh(self, *, new_event: bool = False) -> None:
        try:
            await super().refresh(new_event=new_event)
        except UnknownKey as exc:
            if self._refresher is None:
                raise
            await self._refresher.refresh_unknown(exc)
            await super().refresh(new_event=new_event)


@dataclass(frozen=True, kw_only=True)
class AnsSigner:
    binding: AnsBinding
    dpop: DPoPSigner
    supplier: ArtifactSupplier

    def __post_init__(self) -> None:
        check_validity(self.dpop.certificate, time.time())
        self._current()

    def _current(self) -> Artifacts:
        artifacts, evidence = self.supplier.current()
        token = evidence.token
        leaf = fingerprint(self.dpop.certificate)
        if (
            token.agent_id != self.binding.registration_id
            or str(token.name) != self.binding.ans_name
            or self.dpop.name != token.name
            or not any(cert.fingerprint == leaf for cert in token.valid_identity_certs)
        ):
            message = "The identity certificate and current ANS registration do not match"
            raise VerificationError(message)
        return artifacts

    def sign(self, request: httpx.Request) -> CredentialHandle:
        """Sign the bytes being sent and return only a fingerprint for the audit trail."""
        url = request.url
        if (
            url.scheme != "https"
            or not url.host
            or url.userinfo
            or url.query
            or url.fragment
            or {"authorization", "dpop", "x-scitt-receipt", "x-ans-status-token"}
            & request.headers.keys()
        ):
            message = "Expected an unsigned HTTPS request without credentials, query or fragment"
            raise ValueError(message)
        headers = self._current().headers()
        proof = self.dpop.sign(request.method, str(url), content=request.content)
        request.headers.update(headers)
        request.headers["DPoP"] = proof
        return CredentialHandle.of(proof)
