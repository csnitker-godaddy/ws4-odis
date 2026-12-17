"""Authenticate a configured ANS destination before disclosing a tool call."""

from __future__ import annotations

import asyncio
import re
import ssl
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal
from uuid import UUID

import httpcore
import httpx
from cryptography import x509

from odis_harness.bridge.ans import check_status_age, read_evidence
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS, TrustedLog

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence

    from odis_harness.bridge.ans_registration import AnsBinding

    Send = Callable[[httpx.Request], Awaitable[httpx.Response]]
    ResolveTxt = Callable[[str], Awaitable[Sequence[str]]]

#: With no pin: cross-check the host's `_ans-badge` record, accept any registration whose
#: evidence matches the host, or never contact the destination.
Unpinned = Literal["badge", "evidence", "refuse"]
_UNPINNED = frozenset({"badge", "evidence", "refuse"})
_EVIDENCE_HEADERS = frozenset({"x-scitt-receipt", "x-ans-status-token"})
_TXT = 16
#: Seconds for the preflight, and again for the signed request and its reply.
_TIMEOUT = 10.0
_NXDOMAIN = 3
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


async def doh_txt(
    name: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> tuple[str, ...]:
    """Public TXT strings for a name, over DNS over HTTPS: the lock file has no DNS package."""
    async with httpx.AsyncClient(
        base_url="https://cloudflare-dns.com", trust_env=False, timeout=5, transport=transport
    ) as client:
        response = await client.get(
            "/dns-query",
            params={"name": name, "type": "TXT"},
            headers={"accept": "application/dns-json"},
            follow_redirects=False,
        )
    answer = response.raise_for_status().json()
    entries = answer.get("Answer", []) if isinstance(answer, dict) else None
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict)
        and isinstance(entry.get("name"), str)
        and type(entry.get("type")) is int
        and isinstance(entry.get("data"), str)
        for entry in entries
    ):
        message = f"Malformed TXT answer for {name}"
        raise ValueError(message)
    if answer.get("Status") == _NXDOMAIN:
        return ()
    if answer.get("Status") != 0:
        message = f"TXT lookup for {name} failed"
        raise ValueError(message)
    asked = name.rstrip(".").lower()
    records = []
    for entry in entries:
        # A CNAME chain answers with other names; only the name asked for is the record.
        if entry["type"] == _TXT and entry["name"].rstrip(".").lower() == asked:
            # One TXT record can arrive as several quoted character strings.
            parts = _QUOTED.findall(entry["data"])
            records.append("".join(parts) if parts else entry["data"])
    return tuple(records)


@dataclass(frozen=True)
class _Badge:
    """Evidence fetched from a trusted log for one `_ans-badge` locator (ANS-6 §4.2)."""

    log: TrustedLog
    receipt: bytes
    token: bytes


@dataclass(frozen=True, kw_only=True)
class AnsPeer:
    """A destination selected by the operator and matched against the Router grant."""

    url: str
    logs: Mapping[str, TrustedLog]
    expected: AnsBinding | None = None
    tls: ssl.SSLContext = field(default_factory=ssl.create_default_context)
    network: httpcore.AsyncNetworkBackend | None = None
    #: TXT lookup for the badge fallback, used only when a partner sends no evidence headers.
    resolve_txt: ResolveTxt = doh_txt
    #: Oldest partner status token to accept, in seconds. None accepts it until it expires.
    max_status_age: int | None = None
    #: What an unpinned destination must prove; see `Unpinned`.
    unpinned: Unpinned = "badge"

    def __post_init__(self) -> None:
        url = httpx.URL(self.url)
        if (
            url.scheme != "https"
            or not url.host
            or url.userinfo
            or url.query
            or url.fragment
            or not self.logs
            or (self.expected is not None and self.expected.registry not in self.logs)
        ):
            message = "Expected a configured ANS registry and HTTPS destination"
            raise ValueError(message)
        check_status_age(self.max_status_age)
        if self.unpinned not in _UNPINNED:
            message = "Expected unpinned partners to be badge, evidence or refuse"
            raise ValueError(message)

    async def _verify(
        self,
        response: httpcore.Response,
        host: str,
        expected: AnsBinding | None,
        badge: _Badge | None = None,
        *,
        preflight: bool = False,
    ) -> tuple[AnsBinding, _Badge | None]:
        stream = response.extensions.get("network_stream")
        session = stream.get_extra_info("ssl_object") if stream else None
        if (
            session is None
            or session.server_hostname != host
            or not session.context.check_hostname
            or session.context.verify_mode != ssl.CERT_REQUIRED
        ):
            message = "Expected a TLS connection verified for the ANS destination"
            raise ValueError(message)
        leaf = x509.load_der_x509_certificate(session.getpeercert(binary_form=True))
        headers = httpx.Headers(response.headers)
        # A partner that sends either header chose that path; a bad header never falls back.
        # A reply with no headers takes HEAD's path: the badge evidence if HEAD used it,
        # otherwise a refusal. A reply with headers is verified from them either way.
        if _EVIDENCE_HEADERS & headers.keys() or (badge is None and not preflight):
            receipt, token = read_evidence(headers)
            log = TrustedLog.for_receipt(self.logs, receipt)
            binding = await log.verify_server(
                binding=expected,
                certificate=leaf,
                receipt=receipt,
                token=token,
                host=host,
                max_status_age=self.max_status_age,
            )
            if expected is None and self.unpinned == "badge":
                await self._named_by_badge(binding, host)
            return binding, None
        if badge is not None:
            # The same connection already authenticated by the badge: reuse its evidence.
            binding = await badge.log.verify_server(
                binding=expected,
                certificate=leaf,
                receipt=badge.receipt,
                token=badge.token,
                host=host,
                max_status_age=self.max_status_age,
            )
            return binding, badge
        return await self._from_badge(leaf, host, expected)

    def _locate(self, record: str, host: str) -> tuple[TrustedLog, str, str] | None:
        """ANS-6 §4.2: parse a locator and accept only a URL on a configured log."""
        fields: dict[str, str] = {}
        for part in record.split(";"):
            key, _, value = part.strip().partition("=")
            fields.setdefault(key.strip(), value.strip())
        version = fields.get("version")
        # A malformed version selects a name no registration carries, so it fails below.
        if fields.get("v") != "ans-badge1" or "url" not in fields:
            return None
        url = httpx.URL(fields["url"])
        segments = url.path.split("/")
        matches = [
            log
            for log in self.logs.values()
            if (url.scheme, url.host, url.port)
            == (log.client.base_url.scheme, log.client.base_url.host, log.client.base_url.port)
        ]
        if (
            len(matches) != 1
            or url.userinfo
            or url.query
            or url.fragment
            or len(segments) != 4  # noqa: PLR2004 - "", "v1", "agents", the registration ID
            or segments[:3] != ["", "v1", "agents"]
        ):
            return None
        try:
            registration_id = str(UUID(segments[3]))
        except ValueError:
            return None
        # ANS-6 §4.2: the field selects the name with that exact version prefix.
        prefix = f"{version}." if version is not None else ""
        return matches[0], registration_id, f"ans://{prefix}{host}"

    async def _named_by_badge(self, binding: AnsBinding, host: str) -> None:
        """Without a pin, the host's own `_ans-badge` record says which registration it is."""
        for record in await self.resolve_txt(f"_ans-badge.{host}"):
            located = self._locate(record, host)
            if located is not None and located == (
                self.logs[binding.registry],
                str(binding.registration_id),
                binding.ans_name.lower(),
            ):
                return
        message = "Partner evidence is not the registration its _ans-badge record names"
        raise ValueError(message)

    async def _from_badge(
        self, leaf: x509.Certificate, host: str, expected: AnsBinding | None
    ) -> tuple[AnsBinding, _Badge]:
        """ANS-6 §5.1: authenticate a partner that sends no evidence headers."""
        records = await self.resolve_txt(f"_ans-badge.{host}")
        for record in records:
            located = self._locate(record, host)
            if located is None:
                continue
            log, registration_id, name = located
            path = f"/v1/agents/{registration_id}"
            try:
                badge = _Badge(
                    log=log,
                    receipt=await log.get(f"{path}/receipt"),
                    token=await log.get(f"{path}/status-token"),
                )
                binding = await log.verify_server(
                    binding=expected,
                    certificate=leaf,
                    receipt=badge.receipt,
                    token=badge.token,
                    host=host,
                    max_status_age=self.max_status_age,
                )
            except (*EVIDENCE_ERRORS, httpx.HTTPError):
                continue
            if str(binding.registration_id) == registration_id and binding.ans_name.lower() == name:
                return binding, badge
        message = "No evidence headers and no _ans-badge record that authenticates the partner"
        raise ValueError(message)

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[tuple[AnsBinding, Send]]:
        """HEAD and the signed request must use one TLS connection, with no reconnect."""
        if self.expected is None and self.unpinned == "refuse":
            message = "No registration pin for this ANS destination"
            raise ValueError(message)
        url = httpx.URL(self.url)
        host = url.raw_host.decode("ascii")
        authority = url.netloc.decode("ascii")
        target = httpcore.URL(
            scheme=b"https", host=url.raw_host, port=url.port, target=url.raw_path
        )
        try:
            async with httpcore.AsyncHTTPConnection(
                target.origin, ssl_context=self.tls, network_backend=self.network
            ) as connection:
                # Bound the exchange with the partner, not the caller's own work in between.
                async with asyncio.timeout(_TIMEOUT):
                    head = await connection.request("HEAD", target)
                    if not httpx.codes.is_success(head.status) or not connection.is_available():
                        message = "Partner did not accept the ANS preflight"
                        raise ValueError(message)
                    identity, badge = await self._verify(
                        head, host, self.expected, preflight=True
                    )

                async def send(request: httpx.Request) -> httpx.Response:
                    if request.url != url or request.headers.get("host") != authority:
                        message = "Signed target differs from the authenticated destination"
                        raise ValueError(message)
                    async with (
                        asyncio.timeout(_TIMEOUT),
                        connection.stream(
                            request.method,
                            target,
                            headers=request.headers.raw,
                            content=request.content,
                        ) as reply,
                    ):
                        await self._verify(reply, host, identity, badge)
                        return httpx.Response(
                            reply.status,
                            headers=reply.headers,
                            content=await reply.aread(),
                            request=request,
                        )

                yield identity, send
        except (
            *EVIDENCE_ERRORS,
            httpx.HTTPError,
            TimeoutError,
            httpcore.NetworkError,
            httpcore.TimeoutException,
            httpcore.ProtocolError,
            httpcore.ConnectionNotAvailable,
        ) as exc:
            message = "Could not complete an authenticated ANS request"
            raise ValueError(message) from exc
