"""ANS-6 Method B, revision 2, for a provider adapter sending a buffered HTTPS request.

The adapter supplies the final request after authorization. Discovery and policy
evaluation have no need for the signing key. This path does not carry OAuth tokens.
"""

from __future__ import annotations

import base64
import hashlib
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from jwt.algorithms import ECAlgorithm

if TYPE_CHECKING:
    from uuid import UUID

    import httpx
    from cryptography import x509


def _digest(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, kw_only=True)
class AnsEvidence:
    """One trusted snapshot from the adapter's evidence cache, verified before use."""

    agent_id: UUID
    certificate: x509.Certificate
    receipt: bytes = field(repr=False)
    status: bytes = field(repr=False)
    expires_at: int

    def current(self, now: int) -> bool:
        return (
            self.certificate.not_valid_before_utc.timestamp()
            <= now
            < min(self.expires_at, self.certificate.not_valid_after_utc.timestamp())
        )


@dataclass(frozen=True, kw_only=True)
class AnsSigner:
    evidence: AnsEvidence
    key: ec.EllipticCurvePrivateKey = field(repr=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.key.curve, ec.SECP256R1)
            or self.key.public_key() != self.evidence.certificate.public_key()
            or not self.evidence.receipt
            or not self.evidence.status
        ):
            message = "ANS requires a matching P-256 identity and both evidence artifacts"
            raise ValueError(message)

    def sign(self, request: httpx.Request) -> str:
        """Attach the proof once and return its opaque identifier for local correlation."""
        now = int(time.time())
        if not self.evidence.current(now):
            message = "ANS evidence is outside its validity window"
            raise ValueError(message)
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

        jti = str(uuid4())
        leaf = self.evidence.certificate.public_bytes(Encoding.DER)
        proof = jwt.encode(
            {
                "htm": request.method,
                "htu": str(url.copy_with(raw_path=url.raw_path)),
                "iat": now,
                "jti": jti,
                "ans_profile": 2,
                "ans_agent_id": str(self.evidence.agent_id),
                "ans_status_digest": _digest(self.evidence.status),
                "ans_content_digest": _digest(request.content),
            },
            self.key,
            algorithm="ES256",
            headers={
                "typ": "dpop+jwt",
                "jwk": ECAlgorithm.to_jwk(self.key.public_key(), as_dict=True),
                "x5c": [base64.b64encode(leaf).decode("ascii")],
            },
        )
        request.headers["DPoP"] = proof
        request.headers["X-SCITT-Receipt"] = base64.b64encode(self.evidence.receipt).decode("ascii")
        request.headers["X-ANS-Status-Token"] = base64.b64encode(self.evidence.status).decode(
            "ascii"
        )
        return jti
