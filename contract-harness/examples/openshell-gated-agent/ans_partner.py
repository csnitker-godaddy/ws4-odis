"""Loopback partner verifying ANS evidence from the incoming HTTPS request."""

from __future__ import annotations

import base64
import hashlib
import time
from typing import TYPE_CHECKING
from uuid import uuid4

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from pydantic import BaseModel, ValidationError
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from odis_harness.bridge.ans import METHOD_B_V1, METHOD_B_V2, read_evidence, single_header
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS

if TYPE_CHECKING:
    from starlette.requests import Request

    from odis_harness.bridge.ans_log import Checkpoint
    from odis_harness.bridge.ans_registration import AnsBinding

PATH = "/update_issue"
_MAX_JTI = 128
_FRESHNESS = 120


def _digest(value: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(value).digest()).decode("ascii").rstrip("=")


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
    """The partner serves its own evidence and verifies the caller independently."""

    def __init__(
        self,
        binding: AnsBinding,
        checkpoint: Checkpoint,
        *,
        url: str,
        headers: dict[str, str],
        profile: int = METHOD_B_V2,
    ) -> None:
        self.url = url
        self.headers = headers
        self.binding = binding
        self.checkpoint = checkpoint
        self.profile = profile
        self.seen: set[str] = set()
        self.accepted: dict[str, str] = {}
        self.requests = 0
        self.labels: list[str] = []
        self.app = Starlette(routes=[Route(PATH, self.respond, methods=["HEAD", "POST"])])

    async def respond(self, request: Request) -> Response:
        if request.method == "HEAD":
            return Response(headers=self.headers)
        response = await self.update(request)
        response.headers.update(self.headers)
        return response

    async def update(self, request: Request) -> PlainTextResponse:
        self.requests += 1
        body = await request.body()
        try:
            jti, ans_name = await self._verify(request, body)
        except (*EVIDENCE_ERRORS, jwt.PyJWTError):
            print("[partner] Rejected the ANS proof or evidence")
            return PlainTextResponse("Invalid ANS proof", status_code=401)
        print(f"[partner] Verified SCITT receipt, ACTIVE status and certificate for {ans_name}")
        print("[partner] Verified ES256 proof, method, URL and body digest")
        if self.profile == METHOD_B_V2:
            print("[partner] Verified signed registration ID and status digest")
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

    async def _verify(self, request: Request, body: bytes) -> tuple[str, str]:
        if (
            "authorization" in request.headers
            or str(request.url) != self.url
            or request.scope["raw_path"] != PATH.encode()
        ):
            message = "Unexpected target or credential"
            raise ValueError(message)
        headers = httpx.Headers(request.headers.raw)
        proof = single_header(headers, "DPoP")
        receipt, token = read_evidence(headers)
        leaf, public = _identity_leaf(proof)
        claims = jwt.decode(
            proof,
            public,
            algorithms=["ES256"],
            options={"verify_iat": False, "require": ["iat", "jti"]},
        )
        profile = claims.get("ans_profile", METHOD_B_V1)
        if type(profile) is not int or profile != self.profile:
            message = "Unexpected ANS Method B revision"
            raise ValueError(message)
        evidence = await self.checkpoint.verify_snapshot(
            binding=self.binding,
            profile=self.profile,
            receipt=receipt,
            token=token,
            certificate=leaf,
        )
        now = int(time.time())
        jti = claims["jti"]
        if (
            claims.get("htm") != request.method
            or claims.get("htu") != self.url
            or (
                self.profile == METHOD_B_V2
                and (
                    claims.get("ans_agent_id") != str(self.binding.registration_id)
                    or claims.get("ans_status_digest") != _digest(evidence.status)
                )
            )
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
        return jti, self.binding.ans_name
