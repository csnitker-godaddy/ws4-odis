"""Ephemeral caller, one-entry transparency log and a separate HTTPS server."""

from __future__ import annotations

import base64
import hashlib
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import cbor2
import httpx
import jwt
import rfc8785
from ans_sdk import ANSName
from ans_sdk.scitt import TOKEN_TYPE
from ans_sdk.verify import fingerprint
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from jwt.utils import der_to_raw_signature

if TYPE_CHECKING:
    from pathlib import Path

    from odis_harness.bridge.ans_registration import AnsBinding


def _certificate(*names: x509.GeneralName) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ODIS demo")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(list(names)), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def partner_tls(pem: Path) -> ssl.SSLContext:
    """Trust only this run's loopback certificate for the HTTPS listener."""
    key, server = _certificate(x509.IPAddress(IPv4Address("127.0.0.1")))
    public = server.public_bytes(Encoding.PEM)
    pem.write_bytes(public + key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return ssl.create_default_context(cadata=public.decode("ascii"))


@dataclass(frozen=True)
class Fixture:
    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    origin: str
    responses: dict[str, bytes]

    def transport(self) -> httpx.MockTransport:
        def serve(request: httpx.Request) -> httpx.Response:
            data = self.responses.get(request.url.path)
            return httpx.Response(200, content=data) if data else httpx.Response(404)

        return httpx.MockTransport(serve)


def _detached(value: dict[str, Any], key: ec.EllipticCurvePrivateKey, **headers: str) -> str:
    jws = jwt.api_jws.encode(rfc8785.dumps(value), key, algorithm="ES256", headers=headers)
    protected, _, signature = jws.split(".")
    return f"{protected}..{signature}"


def _sign1(
    key: ec.EllipticCurvePrivateKey,
    payload: bytes,
    headers: dict[int, object],
    proof: dict[int, object] | None = None,
) -> bytes:
    spki = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    protected = cbor2.dumps({1: -7, 4: hashlib.sha256(spki).digest()[:4], **headers})
    signed = cbor2.dumps(["Signature1", protected, b"", payload])
    signature = der_to_raw_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())), key.curve)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, proof or {}, payload, signature]))


def generate(binding: AnsBinding, origin: str = "tl.example.test") -> Fixture:
    name = ANSName.parse(binding.ans_name)
    key, leaf = _certificate(
        x509.UniformResourceIdentifier(binding.ans_name), x509.DNSName(name.host)
    )
    _, server = _certificate(x509.DNSName(name.host))
    log = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    iat = int(now.timestamp())
    identity = {
        "type": "X509-OV-CLIENT",
        "fingerprint": fingerprint(leaf),
        "notAfter": leaf.not_valid_after_utc.isoformat(),
    }
    tls = {
        "type": "X509-DV-SERVER",
        "fingerprint": fingerprint(server),
        "notAfter": server.not_valid_after_utc.isoformat(),
    }
    event = {
        "ansId": str(binding.registration_id),
        "ansName": binding.ans_name,
        "agent": {"host": name.host, "version": f"v{name.version}"},
        "eventType": "AGENT_REGISTERED",
        "raId": "ra.example.test",
        "issuedAt": now.isoformat(),
        "timestamp": now.isoformat(),
        "expiresAt": tls["notAfter"],
        "attestations": {
            "domainValidation": "ACME-DNS-01",
            "dnsRecordsProvisioned": [],
            "identityCerts": [identity],
            "serverCerts": [tls],
        },
    }
    producer = {
        "event": event,
        "keyId": "fixture-ra",
        "signature": _detached(
            event, ec.generate_private_key(ec.SECP256R1()), kid="fixture-ra", raid="ra.example.test"
        ),
    }
    payload = {"logId": str(uuid4()), "producer": producer}
    envelope: dict[str, Any] = {
        "payload": payload,
        "schemaVersion": "V2",
        "status": "ACTIVE",
        "signature": _detached(payload, log, kid=origin),
    }
    receipt = _sign1(
        log,
        rfc8785.dumps(envelope),
        {395: 1, 15: {1: origin, 6: iat}},
        {396: {-1: 1, -2: 0, -3: []}},
    )
    status = {
        1: str(binding.registration_id),
        2: "ACTIVE",
        3: iat,
        4: iat + 3600,
        5: binding.ans_name,
        6: [{1: identity["fingerprint"], 2: identity["type"]}],
        7: [{1: tls["fingerprint"], 2: tls["type"]}],
        8: {},
    }
    spki = log.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).hexdigest()[:8]
    keys = f"{origin}+{kid}+{base64.b64encode(spki).decode()}\n"
    path = f"/v1/agents/{binding.registration_id}"
    return Fixture(
        key,
        leaf,
        origin,
        {
            "/root-keys": keys.encode("ascii"),
            f"{path}/receipt": receipt,
            f"{path}/status-token": _sign1(log, cbor2.dumps(status), {3: TOKEN_TYPE}),
        },
    )
