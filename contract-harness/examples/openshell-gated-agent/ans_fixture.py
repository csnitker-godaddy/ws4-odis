"""Generated ANS evidence for the offline demo, and local partner TLS."""

from __future__ import annotations

import base64
import json
import ssl
import tempfile
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

import cbor2
import httpcore
import httpx
import jwt
from ans_config import TrustConfig
from ans_partner import PATH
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
from openshell_demo import VENDOR_PORT
from pydantic import BaseModel, TypeAdapter

from odis_harness.bridge.ans import AnsSigner, evidence_headers
from odis_harness.bridge.ans_log import (
    COSE_SIGN1,
    ES256,
    STATUS_TYPE,
    TrustedLog,
    inclusion_root,
    key_id,
)
from odis_harness.bridge.ans_registration import AnsBinding  # noqa: TC001 - Pydantic field

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterable
    from contextlib import AsyncExitStack

    from odis_harness.bridge.ans_peer import AnsPeer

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


class Loopback(httpcore.AnyIOBackend):
    """Resolve example partner names locally while preserving TLS SNI and HTTP Host."""

    async def connect_tcp(
        self,
        host: str,  # noqa: ARG002 - the example always routes to loopback.
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore backend interface.
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        return await super().connect_tcp("127.0.0.1", port, timeout, local_address, socket_options)


@dataclass(frozen=True)
class Fixture:
    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    server_key: ec.EllipticCurvePrivateKey
    server: x509.Certificate
    responses: dict[str, bytes]

    def transport(self) -> httpx.MockTransport:
        responses = self.responses

        def serve(request: httpx.Request) -> httpx.Response:
            data = responses.get(request.url.raw_path.decode("ascii"))
            return httpx.Response(200, content=data) if data else httpx.Response(404)

        return httpx.MockTransport(serve)

    def partner_tls(self, pem: Path) -> ssl.SSLContext:
        public = self.server.public_bytes(Encoding.PEM)
        pem.write_bytes(
            public
            + self.server_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        )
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


def generate(binding: AnsBinding, origin: str = _LOG, status: str = "ACTIVE") -> Fixture:
    host = binding.ans_name.removeprefix("ans://v1.0.0.")
    key, leaf = _certificate(x509.DNSName(host))
    server_key, server = _certificate(x509.DNSName(host))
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
        "status": status,
        "signature": _detached(payload, log, kid=origin),
    }
    payload_bytes = _json(envelope)
    receipt = _sign1(
        log, payload_bytes, {395: 1, 15: {1: origin, 6: iat}}, {396: {-1: 1, -2: 0, -3: []}}
    )
    status = {
        1: str(binding.registration_id),
        2: status,
        3: iat,
        4: expiry,
        5: binding.ans_name,
        6: [{1: identity["fingerprint"], 2: identity["type"]}],
        7: [{1: tls["fingerprint"], 2: tls["type"]}],
        8: {},
    }
    public = log.public_key()
    kid = key_id(public)
    spki = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    keys = f"{origin}+{kid.hex()}+{base64.b64encode(spki).decode()}\n"
    root = inclusion_root(payload_bytes, 1, 0, [])
    body = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    signature = log.sign(body.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    checkpoint = {
        "checkpointText": body,
        "signatures": [
            {
                "signerName": origin,
                "signatureType": "c2sp",
                "rawSignature": base64.b64encode(kid + signature).decode("ascii"),
            }
        ],
    }
    history = _json({"checkpoints": [checkpoint]})
    path = f"/v1/agents/{binding.registration_id}"
    return Fixture(
        key,
        leaf,
        server_key,
        server,
        {
            "/root-keys": keys.encode("ascii"),
            "/v1/log/checkpoint/history?order=DESC&limit=10": history,
            "/v1/log/checkpoint/history?fromSize=1&toSize=1&limit=1": history,
            f"{path}/receipt": receipt,
            f"{path}/status-token": _sign1(log, cbor2.dumps(status), {3: STATUS_TYPE}),
        },
    )


async def issue_identity(binding: AnsBinding) -> tuple[AnsSigner, TrustedLog]:
    fixture = generate(binding)
    async with httpx.AsyncClient(
        base_url=f"https://{_LOG}", transport=fixture.transport()
    ) as client:
        log = TrustedLog(registry=binding.registry, origin=_LOG, client=client)
        await log.bootstrap(fixture.responses["/root-keys"].decode("ascii"))
        path = f"/v1/agents/{binding.registration_id}"
        receipt = await log.get(f"{path}/receipt")
        evidence = await log.verify_snapshot(
            binding=binding,
            certificate=fixture.certificate,
            receipt=receipt,
            token=await log.get(f"{path}/status-token"),
        )
        return AnsSigner(key=fixture.key, evidence=evidence), log


class PartnerFixture(BaseModel, extra="forbid"):
    """The local HTTPS service needs its own registration to serve evidence."""

    url: str
    binding: AnsBinding


def partner_fixtures(directory: Path = Path(__file__).parent) -> dict[str, PartnerFixture]:
    return TypeAdapter(dict[str, PartnerFixture]).validate_json(
        (directory / "partner-fixtures.json").read_bytes()
    )


def badge_record(binding: AnsBinding, log_url: str) -> str:
    """The `_ans-badge` TXT value a host publishes for its registration (ANS-6 §4.2)."""
    labels = binding.ans_name.removeprefix("ans://").split(".")
    version = ""
    if labels[0].startswith("v") and labels[0][1:].isdigit() and len(labels) > 3:  # noqa: PLR2004
        # "ans://v1.0.0.jira.example.test": the first three labels are the version.
        version = f"version={'.'.join(labels[:3])}; "
    url = httpx.URL(log_url).join(f"/v1/agents/{binding.registration_id}")
    return f"v=ans-badge1; {version}url={url}"


def fixture_dns(records: dict[str, list[str]]) -> Callable[[str], Awaitable[tuple[str, ...]]]:
    """Answer `_ans-badge` lookups from the generated registrations, as transports answer logs."""

    async def resolve(name: str) -> tuple[str, ...]:
        return tuple(records.get(name.removeprefix("_ans-badge."), ()))

    return resolve


@dataclass(frozen=True)
class PartnerSite:
    peer: AnsPeer
    headers: dict[str, str]
    pem: Path


async def partner_sites(
    stack: AsyncExitStack, directory: Path | None, names: list[str] | None
) -> list[PartnerSite]:
    """Host local HTTPS partners with generated or pre-enrolled server certificates."""
    base = directory or Path(__file__).parent
    config = TrustConfig.load(base)
    partners = partner_fixtures(base)
    selected = names or list(partners)[:1]
    if not selected or not set(selected) <= partners.keys():
        message = f"Choose a demo partner from {list(partners)}"
        raise ValueError(message)
    fixtures = {}
    transports = None
    if directory is None:
        print("[ANS fixture] Generated partner registrations and independent TLs")
        for destination in partners.values():
            alias = destination.binding.registry
            fixtures[alias] = generate(destination.binding, config.registries[alias].origin)
        transports = {alias: fixture.transport() for alias, fixture in fixtures.items()}
    logs = await config.open_logs(stack, base, transports=transports)
    dns: dict[str, list[str]] = {}
    for destination in partners.values():
        alias = destination.binding.registry
        record = badge_record(destination.binding, config.registries[alias].url)
        dns.setdefault(httpx.URL(destination.url).host, []).append(record)
    pem_dir = directory or Path(stack.enter_context(tempfile.TemporaryDirectory()))
    sites = []
    for name in selected:
        destination = partners[name]
        binding = destination.binding
        url = httpx.URL(destination.url)
        if url.port != VENDOR_PORT or url.path != PATH:
            message = f"Expected the demo partner on :{VENDOR_PORT}{PATH}"
            raise ValueError(message)
        if directory is None:
            pem = pem_dir / f"{name}.pem"
            tls = fixtures[binding.registry].partner_tls(pem)
        else:
            pem = base / name / "server.pem"
            tls = ssl.create_default_context(cafile=str(base / name / "server-root.crt"))
        log = logs[binding.registry]
        path = f"/v1/agents/{binding.registration_id}"
        headers = evidence_headers(
            await log.get(f"{path}/receipt"), await log.get(f"{path}/status-token")
        )
        peer = config.peer(destination.url, logs)
        peer = replace(peer, tls=tls, network=Loopback(), resolve_txt=fixture_dns(dns))
        sites.append(PartnerSite(peer, headers, pem))
    return sites
