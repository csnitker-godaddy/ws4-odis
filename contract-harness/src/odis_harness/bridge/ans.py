"""ANS-6 Method B for a provider adapter sending a buffered HTTPS request.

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
    import httpx
    from cryptography import x509

    from odis_harness.bridge.ans_registration import AnsBinding

METHOD_B_V1 = 1
METHOD_B_V2 = 2
_MAX_HEADER = 8192


def evidence_headers(receipt: bytes, token: bytes) -> dict[str, str]:
    return {
        "X-SCITT-Receipt": base64.b64encode(receipt).decode("ascii"),
        "X-ANS-Status-Token": base64.b64encode(token).decode("ascii"),
    }


def single_header(headers: httpx.Headers, name: str) -> str:
    values = headers.get_list(name)
    if len(values) != 1 or len(values[0]) > _MAX_HEADER:
        message = f"Missing, duplicate or oversized {name} header"
        raise ValueError(message)
    return values[0]


def read_evidence(headers: httpx.Headers) -> tuple[bytes, bytes]:
    receipt = single_header(headers, "X-SCITT-Receipt")
    token = single_header(headers, "X-ANS-Status-Token")
    return base64.b64decode(receipt, validate=True), base64.b64decode(token, validate=True)


_MAX_STATUS_AGE = 300


def check_status_age(limit: object) -> None:
    """None, or whole seconds up to the 300 ODIS allows a revocation to take effect."""
    if limit is not None and (
        type(limit) is not int or not 1 <= limit <= _MAX_STATUS_AGE
    ):
        message = "max_status_age must be None or an integer from 1 to 300"
        raise ValueError(message)


def _digest(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, kw_only=True)
class AnsEvidence:
    """One trusted snapshot from the adapter's evidence cache, verified before use."""

    binding: AnsBinding
    certificate: x509.Certificate
    receipt: bytes = field(repr=False)
    status: bytes = field(repr=False)
    issued_at: int
    expires_at: int

    def current(self, now: int) -> bool:
        return (
            max(self.issued_at, self.certificate.not_valid_before_utc.timestamp())
            <= now
            < min(self.expires_at, self.certificate.not_valid_after_utc.timestamp())
        )


@dataclass(kw_only=True)
class AnsSigner:
    evidence: AnsEvidence
    key: ec.EllipticCurvePrivateKey = field(repr=False)
    profile: int = METHOD_B_V2
    #: Oldest status token to sign on, in seconds. None signs until the token expires.
    max_status_age: int | None = None
    _withdrawn: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        check_status_age(self.max_status_age)
        if type(self.profile) is not int or self.profile not in (METHOD_B_V1, METHOD_B_V2):
            message = "Unsupported ANS Method B revision"
            raise ValueError(message)
        if (
            not isinstance(self.key.curve, ec.SECP256R1)
            or self.key.public_key() != self.evidence.certificate.public_key()
            or not self.evidence.receipt
            or not self.evidence.status
        ):
            message = "ANS requires a matching P-256 identity and both evidence artifacts"
            raise ValueError(message)

    def withdraw(self) -> None:
        """Stop signing immediately, even if the last token has time left."""
        self._withdrawn = True

    def sign(self, request: httpx.Request) -> str:
        """Attach the proof once and return its opaque identifier for local correlation."""
        now = int(time.time())
        evidence = self.evidence
        stale = self.max_status_age is not None and now - evidence.issued_at > self.max_status_age
        if self._withdrawn or stale or not evidence.current(now):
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
        leaf = evidence.certificate.public_bytes(Encoding.DER)
        claims: dict[str, str | int] = {
            "htm": request.method,
            "htu": str(url.copy_with(raw_path=url.raw_path)),
            "iat": now,
            "jti": jti,
            "ans_profile": self.profile,
            "ans_content_digest": _digest(request.content),
        }
        if self.profile == METHOD_B_V2:
            claims["ans_agent_id"] = str(evidence.binding.registration_id)
            claims["ans_status_digest"] = _digest(evidence.status)
        proof = jwt.encode(
            claims,
            self.key,
            algorithm="ES256",
            headers={
                "typ": "dpop+jwt",
                "jwk": ECAlgorithm.to_jwk(self.key.public_key(), as_dict=True),
                "x5c": [base64.b64encode(leaf).decode("ascii")],
            },
        )
        request.headers["DPoP"] = proof
        request.headers.update(evidence_headers(evidence.receipt, evidence.status))
        return jti
