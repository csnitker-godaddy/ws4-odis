"""Authenticate a configured ANS destination before disclosing a tool call."""

from __future__ import annotations

import asyncio
import ssl
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import httpcore
import httpx
from cryptography import x509

from odis_harness.bridge.ans import read_evidence
from odis_harness.bridge.ans_log import EVIDENCE_ERRORS

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from odis_harness.bridge.ans_log import Checkpoint
    from odis_harness.bridge.ans_registration import AnsBinding


@dataclass(frozen=True, kw_only=True)
class AnsPeer:
    """A destination selected by the operator and matched against the Router grant."""

    url: str
    binding: AnsBinding
    checkpoint: Checkpoint
    tls: ssl.SSLContext = field(default_factory=ssl.create_default_context)
    network: httpcore.AsyncNetworkBackend | None = None

    def __post_init__(self) -> None:
        url = httpx.URL(self.url)
        if (
            url.scheme != "https"
            or not url.host
            or url.userinfo
            or url.query
            or url.fragment
            or self.binding.registry != self.checkpoint.log.registry
        ):
            message = "Expected a configured ANS registry and HTTPS destination"
            raise ValueError(message)

    async def _verify(self, response: httpcore.Response, host: str) -> None:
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
        receipt, token = read_evidence(httpx.Headers(response.headers))
        await self.checkpoint.verify_server(
            binding=self.binding, certificate=leaf, receipt=receipt, token=token, host=host
        )

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[Callable[[httpx.Request], Awaitable[httpx.Response]]]:
        """HEAD and the signed request must use one TLS connection, with no reconnect."""
        url = httpx.URL(self.url)
        host = url.raw_host.decode("ascii")
        authority = url.netloc.decode("ascii")
        target = httpcore.URL(
            scheme=b"https", host=url.raw_host, port=url.port, target=url.raw_path
        )
        try:
            async with (
                asyncio.timeout(10),
                httpcore.AsyncHTTPConnection(
                    target.origin, ssl_context=self.tls, network_backend=self.network
                ) as connection,
            ):
                head = await connection.request("HEAD", target)
                if not httpx.codes.is_success(head.status) or not connection.is_available():
                    message = "Partner did not accept the ANS preflight"
                    raise ValueError(message)
                await self._verify(head, host)

                async def send(request: httpx.Request) -> httpx.Response:
                    if request.url != url or request.headers.get("host") != authority:
                        message = "Signed target differs from the authenticated destination"
                        raise ValueError(message)
                    async with connection.stream(
                        request.method, target, headers=request.headers.raw, content=request.content
                    ) as reply:
                        await self._verify(reply, host)
                        return httpx.Response(
                            reply.status,
                            headers=reply.headers,
                            content=await reply.aread(),
                            request=request,
                        )

                yield send
        except (
            *EVIDENCE_ERRORS,
            TimeoutError,
            httpcore.NetworkError,
            httpcore.TimeoutException,
            httpcore.ProtocolError,
            httpcore.ConnectionNotAvailable,
        ) as exc:
            message = "Could not complete an authenticated ANS request"
            raise ValueError(message) from exc
