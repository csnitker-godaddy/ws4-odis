"""Generated ANS evidence for the offline demo, and local partner TLS."""

from __future__ import annotations

import ipaddress
import json
import ssl
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import uuid4

import cbor2
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from jwt.utils import der_to_raw_signature

from odis_harness.bridge.ans import AnsSigner
from odis_harness.bridge.ans_log import (
    COSE_SIGN1,
    ES256,
    STATUS_TYPE,
    TrustedLog,
    inclusion_root,
    key_id,
)

if TYPE_CHECKING:
    from pathlib import Path

    from odis_harness.bridge.ans_registration import AnsBinding

_LOG = "tl.example.test"
_RA = "ra.example.test"


def _certificate(san: x509.GeneralName) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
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


def _sign1(
    key: ec.EllipticCurvePrivateKey,
    payload: bytes,
    headers: dict[int, object],
    proof: dict[int, object] | None = None,
) -> bytes:
    protected = cbor2.dumps({1: ES256, 4: key_id(key.public_key()), **headers})
    signed = cbor2.dumps(["Signature1", protected, b"", payload])
    signature = der_to_raw_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())), key.curve)
    return cbor2.dumps(cbor2.CBORTag(COSE_SIGN1, [protected, proof or {}, payload, signature]))


def _fingerprint(leaf: x509.Certificate) -> str:
    return "SHA256:" + leaf.fingerprint(hashes.SHA256()).hex()


def issue_identity(binding: AnsBinding) -> tuple[AnsSigner, TrustedLog]:
    host = binding.ans_name.removeprefix("ans://v1.0.0.")
    key, leaf = _certificate(x509.DNSName(host))
    _, server = _certificate(x509.DNSName(host))
    log = ec.generate_private_key(ec.SECP256R1())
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
        "ansId": str(binding.registration_id),
        "ansName": binding.ans_name,
        "agent": {"host": host, "version": "1.0.0"},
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
    payload_bytes = _json(envelope)
    receipt = _sign1(
        log, payload_bytes, {395: 1, 15: {1: _LOG, 6: iat}}, {396: {-1: 1, -2: 0, -3: []}}
    )
    status = {
        1: str(binding.registration_id),
        2: "ACTIVE",
        3: iat,
        4: expiry,
        5: binding.ans_name,
        6: [{1: identity["fingerprint"], 2: identity["type"]}],
        7: [{1: tls["fingerprint"], 2: tls["type"]}],
        8: {},
    }
    public = log.public_key()
    trusted = TrustedLog(
        _LOG, {key_id(public): public}, 1, inclusion_root(payload_bytes, 1, 0, []), _RA
    )
    evidence = trusted.verify_snapshot(
        binding=binding,
        certificate=leaf,
        receipt=receipt,
        token=_sign1(log, cbor2.dumps(status), {3: STATUS_TYPE}),
    )
    return AnsSigner(key=key, evidence=evidence), trusted
