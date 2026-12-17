"""HTTPS receiver verifying the ANS caller before applying its own ticket policy."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING
from urllib.parse import urlsplit
from uuid import uuid4

from ans_sdk import ANSError, DPoPVerifier, MemoryReplayStore
from pydantic import BaseModel, ValidationError
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

if TYPE_CHECKING:
    from uuid import UUID

    from ans_sdk import RootKeys
    from starlette.requests import Request

PATH = "/update_issue"


class IssueFields(BaseModel, extra="forbid"):
    labels: list[str]


class IssueUpdate(BaseModel, extra="forbid"):
    issue_key: str
    fields: IssueFields


class Partner:
    """One local service with its own access rule and replay cache."""

    def __init__(self, keys: RootKeys, *, url: str, caller_id: UUID, caller_name: str) -> None:
        self.url = url
        self.caller_id = caller_id
        self.caller_name = caller_name
        self.verifier = DPoPVerifier(
            keys, trusted_authorities=[urlsplit(url).netloc], replay=MemoryReplayStore()
        )
        self.verified: dict[str, str] = {}
        self.requests = 0
        self.labels: list[str] = []
        self.app = Starlette(routes=[Route(PATH, self.update, methods=["POST"])])

    async def update(self, request: Request) -> PlainTextResponse:
        self.requests += 1
        if (
            "authorization" in request.headers
            or str(request.url) != self.url
            or request.scope["raw_path"] != PATH.encode()
        ):
            return PlainTextResponse("Unexpected target or credential", status_code=401)
        body = await request.body()
        try:
            caller = await self.verifier.verify(
                request.method, str(request.url), request.headers.raw, content=body
            )
        except ANSError:
            print("[partner] Rejected the ANS proof or evidence")
            return PlainTextResponse("Invalid ANS proof", status_code=401)

        print(f"[partner] Verified {caller.name}  status={caller.status}")
        print("[partner] Verified receipt, identity certificate and proof for this POST and body")
        proof = request.headers["dpop"].encode("ascii")
        handle = "sha256:" + hashlib.sha256(proof).hexdigest()
        request_id = str(uuid4())
        self.verified[handle] = request_id
        headers = {"X-Request-ID": request_id}
        try:
            action = IssueUpdate.model_validate_json(body)
        except ValidationError:
            return PlainTextResponse("Invalid label update", status_code=400, headers=headers)
        if (
            caller.agent_id != self.caller_id
            or str(caller.name) != self.caller_name
            or action.issue_key != "APF-123"
        ):
            print(f"[partner] DENY  caller has no grant for {action.issue_key}")
            return PlainTextResponse("Outside partner grant", status_code=403, headers=headers)
        self.labels = action.fields.labels
        print(f"[partner] ALLOW  updated labels on {action.issue_key} in memory")
        return PlainTextResponse("partner updated APF-123", headers=headers)
