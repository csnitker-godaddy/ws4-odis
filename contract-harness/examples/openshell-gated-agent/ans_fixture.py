"""Local ANS test issuer. Each run gets its own identity, one-leaf log and TLS server."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import ssl
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

import cbor2
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from jwt.utils import der_to_raw_signature, raw_to_der_signature

from odis_harness.bridge.ans import AnsEvidence, AnsSigner

if TYPE_CHECKING:
    from pathlib import Path

HOST = "jira.example.test"
ANS_NAME = f"ans://v1.0.0.{HOST}"
_LOG = "tl.example.test"
_RA = "ra.example.test"
_STATUS_TYPE = "application/ans-status-token+cbor"
_COSE_SIGN1 = 18
_ES256 = -7


def _certificate(
    san: x509.DNSName | x509.IPAddress,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, str(san.value))])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def partner_tls(pem: Path) -> ssl.SSLContext:
    """Only the partner's TLS material goes into this temporary server PEM."""
    key, cert = _certificate(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    public = cert.public_bytes(Encoding.PEM)
    pem.write_bytes(public + key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return ssl.create_default_context(cadata=public.decode("ascii"))


def _json(value: object) -> bytes:
    # The fixture contains only ASCII keys/strings, booleans and integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _detached(value: object, key: ec.EllipticCurvePrivateKey, **headers: str) -> str:
    jws = jwt.api_jws.encode(_json(value), key, algorithm="ES256", headers=headers)
    protected, _, signature = jws.split(".")
    return f"{protected}..{signature}"


def _kid(public: ec.EllipticCurvePublicKey) -> bytes:
    spki = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).digest()[:4]


def _sign1(
    key: ec.EllipticCurvePrivateKey,
    payload: bytes,
    headers: dict[int, object],
    proof: dict[int, object] | None = None,
) -> bytes:
    protected = cbor2.dumps({1: _ES256, 4: _kid(key.public_key()), **headers})
    signed = cbor2.dumps(["Signature1", protected, b"", payload])
    signature = der_to_raw_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())), key.curve)
    return cbor2.dumps(cbor2.CBORTag(_COSE_SIGN1, [protected, proof or {}, payload, signature]))


def _fingerprint(leaf: x509.Certificate) -> str:
    return "SHA256:" + leaf.fingerprint(hashes.SHA256()).hex()


def issue_identity() -> tuple[AnsSigner, ec.EllipticCurvePublicKey]:
    key, leaf = _certificate(x509.DNSName(HOST))
    _, server = _certificate(x509.DNSName(HOST))
    log = ec.generate_private_key(ec.SECP256R1())
    agent_id = uuid4()
    now = datetime.now(UTC).replace(microsecond=0)
    iat = int(now.timestamp())
    expiry = iat + 300
    identity = {
        "type": "X509-EXTERNAL",
        "fingerprint": _fingerprint(leaf),
        "notAfter": leaf.not_valid_after_utc.isoformat(),
        "issuerRevocationStatus": "unknown",
        "sharedKey": False,
    }
    tls = {
        "type": "X509-DV-SERVER",
        "fingerprint": _fingerprint(server),
        "notAfter": server.not_valid_after_utc.isoformat(),
    }
    event = {
        "ansId": str(agent_id),
        "ansName": ANS_NAME,
        "agent": {"host": HOST, "version": "1.0.0"},
        "eventType": "AGENT_REGISTERED",
        "raId": _RA,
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
            event, ec.generate_private_key(ec.SECP256R1()), kid="fixture-ra", raid=_RA
        ),
    }
    payload = {"logId": str(uuid4()), "producer": producer}
    envelope = {
        "payload": payload,
        "schemaVersion": "V3",
        "status": "ACTIVE",
        "signature": _detached(payload, log, kid=_LOG),
    }
    receipt = _sign1(
        log, _json(envelope), {395: 1, 15: {1: _LOG, 6: iat}}, {396: {-1: 1, -2: 0, -3: []}}
    )
    status = {
        1: str(agent_id),
        2: "ACTIVE",
        3: iat,
        4: expiry,
        5: ANS_NAME,
        6: [{1: identity["fingerprint"], 2: identity["type"]}],
        7: [{1: tls["fingerprint"], 2: tls["type"]}],
        8: {},
    }
    evidence = AnsEvidence(
        agent_id=agent_id,
        certificate=leaf,
        receipt=receipt,
        expires_at=expiry,
        status=_sign1(log, cbor2.dumps(status), {3: _STATUS_TYPE}),
    )
    return AnsSigner(key=key, evidence=evidence), log.public_key()


def _verify_sign1(raw: bytes, public: ec.EllipticCurvePublicKey) -> bytes:
    tag = cbor2.loads(raw)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != _COSE_SIGN1:
        message = "Expected COSE Sign1"
        raise ValueError(message)
    protected, proof, payload, signature = tag.value
    if not isinstance(payload, bytes):
        message = "Expected an attached COSE payload"
        raise TypeError(message)
    signed = cbor2.dumps(["Signature1", protected, b"", payload])
    public.verify(raw_to_der_signature(signature, public.curve), signed, ec.ECDSA(hashes.SHA256()))
    headers = cbor2.loads(protected)
    if headers[1] != _ES256 or headers[4] != _kid(public):
        message = "Unexpected COSE envelope"
        raise ValueError(message)
    if proof:
        path = proof[396]
        if (
            headers[395] != 1
            or headers[15][1] != _LOG
            or (path[-1], path[-2], list(path[-3])) != (1, 0, [])
        ):
            message = "Expected a receipt for the single fixture leaf"
            raise ValueError(message)
    elif headers[3] != _STATUS_TYPE:
        message = "Expected an ANS status token"
        raise ValueError(message)
    return payload


def verify_snapshot(
    *,
    receipt: bytes,
    token: bytes,
    certificate: x509.Certificate,
    log_key: ec.EllipticCurvePublicKey,
) -> AnsEvidence:
    """Check the caller's wire evidence against the independent fixture log key."""
    envelope = json.loads(_verify_sign1(receipt, log_key))
    event = envelope["payload"]["producer"]["event"]
    status = cbor2.loads(_verify_sign1(token, log_key))
    evidence = AnsEvidence(
        agent_id=UUID(status[1]),
        certificate=certificate,
        receipt=receipt,
        status=token,
        expires_at=status[4],
    )
    sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    now = int(datetime.now(UTC).timestamp())
    if not (
        event["ansId"] == status[1] == str(evidence.agent_id)
        and event["ansName"] == status[5] == ANS_NAME
        and event["agent"]["host"] == HOST in sans.value.get_values_for_type(x509.DNSName)
        and status[2] == "ACTIVE"
        and status[3] <= now
        and evidence.current(now)
        and _fingerprint(certificate) in [entry[1] for entry in status[6]]
    ):
        message = "ANS registration, status or certificate mismatch"
        raise ValueError(message)
    return evidence
