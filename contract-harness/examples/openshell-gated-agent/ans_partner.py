"""Loopback partner verifying ANS evidence from the incoming HTTPS request."""

from __future__ import annotations

import base64
import hashlib
import time
from typing import TYPE_CHECKING
from uuid import uuid4

import cbor2
import jwt
from ans_fixture import ANS_NAME, verify_snapshot
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from openshell_demo import VENDOR_PORT
from pydantic import BaseModel, ValidationError
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

if TYPE_CHECKING:
    from uuid import UUID

    from starlette.requests import Request

PATH = "/update_issue"
PARTNER_URL = f"https://127.0.0.1:{VENDOR_PORT}{PATH}"
_MAX_HEADER = 8192
_MAX_JTI = 128
_FRESHNESS = 120
_PROFILE = 2


def _digest(value: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(value).digest()).decode("ascii").rstrip("=")


def _header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    if len(values) != 1 or len(values[0]) > _MAX_HEADER:
        message = f"Missing, duplicate or oversized {name} header"
        raise ValueError(message)
    return values[0]


def _identity_leaf(proof: str) -> tuple[x509.Certificate, ec.EllipticCurvePublicKey]:
    # The header supplies a candidate key. Trust comes from the signed status token.
    header = jwt.get_unverified_header(proof)
    chain = header.get("x5c")
    if not isinstance(chain, list) or len(chain) != 1 or not isinstance(chain[0], str):
        message = "Expected one identity certificate"
        raise ValueError(message)
    leaf = x509.load_der_x509_certificate(base64.b64decode(chain[0], validate=True))
    public = leaf.public_key()
    if (
        not isinstance(public, ec.EllipticCurvePublicKey)
        or not isinstance(public.curve, ec.SECP256R1)
        or header
        != {
            "alg": "ES256",
            "typ": "dpop+jwt",
            "jwk": ECAlgorithm.to_jwk(public, as_dict=True),
            "x5c": chain,
        }
    ):
        message = "Expected the certificate's P-256 public key in the proof"
        raise ValueError(message)
    return leaf, public


class IssueFields(BaseModel, extra="forbid"):
    labels: list[str]


class IssueUpdate(BaseModel, extra="forbid"):
    issue_key: str
    fields: IssueFields


class Partner:
    """Only the expected registration and the log public key are provisioned here."""

    def __init__(self, agent_id: UUID, log_key: ec.EllipticCurvePublicKey) -> None:
        self.agent_id = agent_id
        self.log_key = log_key
        self.seen: set[str] = set()
        self.accepted: dict[str, str] = {}
        self.requests = 0
        self.labels: list[str] = []
        self.app = Starlette(routes=[Route(PATH, self.update, methods=["POST"])])

    async def update(self, request: Request) -> PlainTextResponse:
        self.requests += 1
        body = await request.body()
        try:
            jti = self._verify(request, body)
        except (
            ValueError,
            TypeError,
            LookupError,
            cbor2.CBORError,
            jwt.PyJWTError,
            InvalidSignature,
            UnsupportedAlgorithm,
            x509.ExtensionNotFound,
        ):
            print("[partner] Rejected the ANS proof or evidence")
            return PlainTextResponse("Invalid ANS proof", status_code=401)
        print(f"[partner] Verified SCITT receipt, ACTIVE status and certificate for {ANS_NAME}")
        print(
            "[partner] Verified ES256 proof, registration ID, method, URL, body and status digest"
        )
        # Local partner policy only grants this registration access to one ticket.
        try:
            action = IssueUpdate.model_validate_json(body)
        except ValidationError:
            return PlainTextResponse("Invalid label update", status_code=400)
        if action.issue_key != "APF-123":
            print("[partner] DENY  issue outside the partner grant")
            return PlainTextResponse("Issue outside partner grant", status_code=403)
        self.labels = action.fields.labels
        print(f"[partner] ALLOW  updated labels on {action.issue_key} in memory")
        request_id = str(uuid4())
        self.accepted[jti] = request_id
        return PlainTextResponse("partner updated APF-123", headers={"X-Request-ID": request_id})

    def _verify(self, request: Request, body: bytes) -> str:
        if (
            "authorization" in request.headers
            or str(request.url) != PARTNER_URL
            or request.scope["raw_path"] != PATH.encode()
        ):
            message = "Unexpected target or credential"
            raise ValueError(message)
        proof = _header(request, "DPoP")
        leaf, public = _identity_leaf(proof)
        claims = jwt.decode(
            proof,
            public,
            algorithms=["ES256"],
            options={"verify_iat": False, "require": ["iat", "jti"]},
        )
        evidence = verify_snapshot(
            receipt=base64.b64decode(_header(request, "X-SCITT-Receipt"), validate=True),
            token=base64.b64decode(_header(request, "X-ANS-Status-Token"), validate=True),
            certificate=leaf,
            log_key=self.log_key,
        )
        now = int(time.time())
        jti = claims["jti"]
        if (
            claims.get("htm") != request.method
            or claims.get("htu") != PARTNER_URL
            or type(claims.get("ans_profile")) is not int
            or claims["ans_profile"] != _PROFILE
            or evidence.agent_id != self.agent_id
            or claims.get("ans_agent_id") != str(evidence.agent_id)
            or claims.get("ans_status_digest") != _digest(evidence.status)
            or claims.get("ans_content_digest") != _digest(body)
            or "ath" in claims
            or type(claims["iat"]) is not int
            or abs(now - claims["iat"]) > _FRESHNESS
            or not isinstance(jti, str)
            or not 0 < len(jti.encode()) <= _MAX_JTI
            or jti in self.seen
        ):
            message = "Proof does not match this request or is no longer usable"
            raise ValueError(message)
        # One event loop, no await between checking and consuming the proof.
        self.seen.add(jti)
        return jti
