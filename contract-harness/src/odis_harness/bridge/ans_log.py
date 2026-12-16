"""Offline ANS verification using pinned TL keys and a signed checkpoint."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)
from cryptography.x509.oid import ExtendedKeyUsageOID
from jwt.utils import raw_to_der_signature

from odis_harness.bridge.ans import METHOD_B_V1, METHOD_B_V2, AnsEvidence

if TYPE_CHECKING:
    from collections.abc import Sequence

    from odis_harness.bridge.ans_registration import AnsBinding

STATUS_TYPE = "application/ans-status-token+cbor"
COSE_SIGN1 = 18
ES256 = -7
_SHA256_SIZE = 32
_MAX_TREE_SIZE = (1 << 63) - 1
EVIDENCE_ERRORS = (
    ValueError,
    TypeError,
    LookupError,
    cbor2.CBORError,
    InvalidSignature,
    UnsupportedAlgorithm,
    x509.ExtensionNotFound,
    x509.DuplicateExtension,
)


def _decode(raw: bytes) -> object:
    stream = io.BytesIO(raw)
    value = cbor2.load(stream, allow_duplicate_keys=False, max_depth=16)
    if stream.read(1):
        message = "Trailing bytes in ANS evidence"
        raise ValueError(message)
    return value


def _sign1(raw: bytes) -> cbor2.CBORTag:
    tag = _decode(raw)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != COSE_SIGN1:
        message = "Expected COSE Sign1"
        raise ValueError(message)
    return tag


def receipt_tree_size(receipt: bytes) -> int:
    """An untrusted lookup hint. Verification checks the signed tree head and path."""
    size = _sign1(receipt).value[1][396][-1]
    if type(size) is not int or not 1 <= size <= _MAX_TREE_SIZE:
        message = "Invalid receipt tree size"
        raise ValueError(message)
    return size


def _check_signing_usage(certificate: x509.Certificate) -> None:
    """ANS-2 §3 permits a signing leaf without the TLS clientAuth EKU."""
    allowed = {
        ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    }
    for extension in certificate.extensions:
        usage = extension.value
        if isinstance(usage, x509.KeyUsage) and not usage.digital_signature:
            message = "Identity certificate disallows digital signatures"
            raise ValueError(message)
        if isinstance(usage, x509.ExtendedKeyUsage) and allowed.isdisjoint(usage):
            message = "Identity certificate EKU disallows Method B"
            raise ValueError(message)


def key_id(public: ec.EllipticCurvePublicKey) -> bytes:
    spki = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).digest()[:4]


def _pinned_keys(text: str, origin: str) -> dict[bytes, ec.EllipticCurvePublicKey]:
    keys: dict[bytes, ec.EllipticCurvePublicKey] = {}
    for line in text.splitlines():
        name, kid, encoded = line.split("+", 2)
        spki = base64.b64decode(encoded, validate=True).removeprefix(b"\x02")
        key = load_der_public_key(spki)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            message = "Expected a P-256 TL verification key"
            raise TypeError(message)
        identifier = key_id(key)
        if name != origin or identifier.hex() != kid.lower():
            message = "TL key does not match the pinned origin or key ID"
            raise ValueError(message)
        if identifier in keys and keys[identifier] != key:
            message = "Conflicting pinned keys for the same TL key ID"
            raise ValueError(message)
        keys[identifier] = key
    return keys


def inclusion_root(leaf: bytes, size: int, index: int, path: Sequence[bytes]) -> bytes:
    """RFC 9162 §2.1.3.2, including a partial subtree at the right edge."""
    if (
        type(size) is not int
        or type(index) is not int
        or not 0 <= index < size
        or not isinstance(path, (list, tuple))
    ):
        message = "Invalid receipt position"
        raise ValueError(message)
    root = hashlib.sha256(b"\x00" + leaf).digest()
    last = size - 1
    for sibling in path:
        if not last or not isinstance(sibling, bytes) or len(sibling) != _SHA256_SIZE:
            message = "Invalid receipt path"
            raise ValueError(message)
        if index & 1 or index == last:
            root = hashlib.sha256(b"\x01" + sibling + root).digest()
            while index and not index & 1:
                index >>= 1
                last >>= 1
        else:
            root = hashlib.sha256(b"\x01" + root + sibling).digest()
        index >>= 1
        last >>= 1
    if last:
        message = "Incomplete receipt path"
        raise ValueError(message)
    return root


@dataclass(frozen=True)
class TrustedLog:
    """One registry's issuing RA, pinned log keys and authenticated tree head."""

    origin: str
    keys: dict[bytes, ec.EllipticCurvePublicKey]
    size: int
    root: bytes
    ra_id: str

    @classmethod
    def from_history(cls, pinned_keys: str, history: bytes, *, ra_id: str) -> TrustedLog:
        checkpoints = json.loads(history)["checkpoints"]
        if len(checkpoints) != 1:
            message = "Expected one checkpoint for the receipt's tree size"
            raise ValueError(message)
        checkpoint = checkpoints[0]
        body = checkpoint["checkpointText"]
        if not isinstance(body, str):
            message = "Expected signed checkpoint text"
            raise TypeError(message)
        origin, size, root = body.splitlines()
        keys = _pinned_keys(pinned_keys, origin)
        # Only a pinned signature over the note authenticates the tree head.
        for entry in checkpoint["signatures"]:
            if entry["signatureType"] not in ("c2sp", "C2SP") or entry["signerName"] != origin:
                continue
            signature = base64.b64decode(entry["rawSignature"], validate=True)
            key = keys.get(signature[:4])
            if key is None:
                continue
            try:
                key.verify(signature[4:], body.encode("ascii"), ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                continue
            return cls(origin, keys, int(size), base64.b64decode(root, validate=True), ra_id)
        message = "No valid TL checkpoint signature from the pinned log"
        raise ValueError(message)

    def _verify_sign1(self, raw: bytes, *, receipt: bool) -> bytes:
        protected, proof, payload, signature = _sign1(raw).value
        headers = _decode(protected)
        if not isinstance(headers, Mapping) or not isinstance(proof, Mapping):
            message = "Expected COSE header maps"
            raise TypeError(message)
        key = self.keys.get(headers[4])
        if key is None or headers[1] != ES256 or not isinstance(payload, bytes):
            message = "Unexpected COSE envelope or signing key"
            raise ValueError(message)
        signed = cbor2.dumps(["Signature1", protected, b"", payload])
        key.verify(raw_to_der_signature(signature, key.curve), signed, ec.ECDSA(hashes.SHA256()))
        claims = headers.get(15, {})
        if not isinstance(claims, Mapping) or claims.get(1, self.origin) != self.origin:
            message = "COSE issuer does not match the trusted log"
            raise ValueError(message)
        if receipt:
            path = proof[396]
            # The receipt's path and advisory root are unsigned. Use the trusted root.
            if (
                headers[395] != 1
                or path[-1] != self.size
                or inclusion_root(payload, path[-1], path[-2], path[-3]) != self.root
            ):
                message = "Receipt does not match the TL checkpoint"
                raise ValueError(message)
        elif headers[3] != STATUS_TYPE:
            message = "Expected an ANS status token"
            raise ValueError(message)
        return payload

    def verify_snapshot(
        self,
        *,
        binding: AnsBinding,
        receipt: bytes,
        token: bytes,
        certificate: x509.Certificate,
        profile: int = METHOD_B_V2,
    ) -> AnsEvidence:
        envelope = json.loads(self._verify_sign1(receipt, receipt=True))
        event = envelope["payload"]["producer"]["event"]
        status = _decode(self._verify_sign1(token, receipt=False))
        if not isinstance(status, Mapping):
            message = "Expected an ANS status map"
            raise TypeError(message)
        agent = event["agent"]
        host = agent["host"].lower()
        version = f"v{agent['version']}." if "version" in agent else ""
        name = f"ans://{version}{host}"
        evidence = AnsEvidence(
            binding=binding,
            certificate=certificate,
            receipt=receipt,
            status=token,
            issued_at=status[3],
            expires_at=status[4],
        )
        now = int(time.time())
        digest = certificate.fingerprint(hashes.SHA256())
        fingerprints = (digest, "SHA256:" + digest.hex())
        if not (
            event["raId"] == self.ra_id
            and event["ansId"] == status[1] == str(binding.registration_id)
            and event["ansName"].lower() == status[5].lower() == name == binding.ans_name
            and status[2] == "ACTIVE"
            and type(status[3]) is int
            and type(status[4]) is int
            and evidence.current(now)
            and any(entry[1] in fingerprints for entry in status[6])
        ):
            message = "ANS registration, ACTIVE status or identity certificate mismatch"
            raise ValueError(message)
        _check_signing_usage(certificate)
        sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = [value.lower() for value in sans.get_values_for_type(x509.DNSName)]
        uris = [
            uri.lower()
            for uri in sans.get_values_for_type(x509.UniformResourceIdentifier)
            if uri.lower().startswith("ans:")
        ]
        if profile == METHOD_B_V1:
            # spec-v0.1 §7.5 binds the dedicated credential by its full ANS URI.
            if not version or uris != [name]:
                message = "Method B v1 requires the registered versioned ANS URI SAN"
                raise ValueError(message)
        elif profile != METHOD_B_V2 or host not in dns or any(uri != name for uri in uris):
            message = "Method B v2 requires the registered DNS SAN and consistent ANS URIs"
            raise ValueError(message)
        return evidence
