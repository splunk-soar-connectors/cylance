# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Real HTTPX2 wire requests and public SDK state, with no patched clients."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import pytest
from soar_sdk.asset_state import AssetState
from soar_sdk.exceptions import ActionFailure

from src.app import create_cylance_app
from src.asset import Asset
import httpx2
from src.actions.response import validate_api_response
from src.auth import (
    CylanceAuth,
    get_authenticated_cylance_client,
)


def test_jwt_exchange_bearer_retry_and_sanitized_errors():
    secret = "local-loopback-signing-key-not-a-vendor-credential"  # pragma: allowlist secret - synthetic loopback key
    events = []

    class Handler(BaseHTTPRequestHandler):
        exchanges = 0
        reads = 0
        writes = 0
        token_failure = False

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/globallists/v2":
                Handler.writes += 1
                events.append(("write", payload, self.headers.get("Authorization")))
                self.send_response(401 if Handler.writes == 1 else 200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            assert self.path == "/auth/v2/token"
            if Handler.token_failure:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"private_detail":"not-for-errors"}')
                return
            claims = jwt.decode(
                payload["auth_token"],
                secret,
                algorithms=["HS256"],
                issuer="http://cylance.com",
            )
            assert claims["tid"] == "fixture-tenant"
            assert claims["sub"] == "fixture-application"
            assert claims["exp"] - claims["iat"] == 1800
            assert claims["jti"]
            assert "grant_type" not in payload
            assert self.headers.get("Authorization") is None
            Handler.exchanges += 1
            events.append(("exchange", self.path))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"access_token": f"fixture-token-{Handler.exchanges}"}
                ).encode()
            )

        def do_GET(self):
            events.append(("read", self.path, self.headers.get("Authorization")))
            Handler.reads += 1
            status = 401 if Handler.reads == 1 else 200
            if self.path == "/always-unauthorized":
                status = 401
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"page_items": [], "private_detail": "not-for-errors"}
                ).encode()
            )

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app = create_cylance_app()
    state = AssetState(app.actions_manager, "auth", "offline-fixture", encrypted=False)
    asset = Asset(
        tenant_id="fixture-tenant",
        application_id="fixture-application",
        application_secret=secret,
        region_code="North America",
    )
    # Bind the real SDK state partition to this isolated asset; production uses
    # App's normal asset lifecycle and encrypted state without private access.
    asset._auth_state = state
    with get_authenticated_cylance_client(asset) as configured:
        assert type(configured) is httpx2.Client
        assert isinstance(configured.auth, CylanceAuth)
        assert str(configured.base_url) == "https://protectapi.cylance.com"
    base_url = f"http://127.0.0.1:{server.server_port}"
    client = httpx2.Client(
        base_url=base_url,
        auth=CylanceAuth(
            state,
            asset.application_id,
            asset.application_secret,
            asset.tenant_id,
            base_url + "/auth/v2/token",
        ),
        event_hooks={"response": [validate_api_response]},
        timeout=3,
        follow_redirects=False,
    )
    try:
        assert client.get("/devices/v2").json()["page_items"] == []
        assert Handler.exchanges == 2
        assert state["access_token"] == "fixture-token-2"
        reads = [event for event in events if event[0] == "read"]
        assert reads[0][2] == "Bearer fixture-token-1"
        assert reads[1][2] == "Bearer fixture-token-2"
        assert all("auth_token" not in event[1] for event in events)
        body = {"sha256": "fixture-hash", "reason": "local fixture"}
        assert client.post("/globallists/v2", json=body).json() == {}
        writes = [event for event in events if event[0] == "write"]
        assert len(writes) == 2
        assert writes[0][1] == writes[1][1] == body
        assert writes[0][2] != writes[1][2]
        exchanges = Handler.exchanges
        with pytest.raises(ActionFailure, match="HTTP status 401") as error:
            client.get("/always-unauthorized")
        assert Handler.exchanges == exchanges + 1
        assert "not-for-errors" not in str(error.value)
        assert "fixture-token" not in str(error.value)
        Handler.token_failure = True
        with pytest.raises(
            ActionFailure, match="access token: HTTP status 400"
        ) as error:
            client.get("/devices/v2")
        assert "not-for-errors" not in str(error.value)
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
