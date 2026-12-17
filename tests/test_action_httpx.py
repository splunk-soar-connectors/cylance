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
"""Run actual action handlers through native HTTPX2 and a local trusted TLS peer.

The local proxy terminates CONNECT itself and never opens an outbound socket.
No client, action, SDK model, response, or transport is patched.
"""

import json
from urllib.parse import parse_qs, urlsplit
import os
import ssl
import subprocess
import threading
from typing import ClassVar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from soar_sdk.asset_state import AssetState
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from src.actions.make_request import make_request
from src.actions.block_hash import BlockHashParams, block_hash
from src.actions.get_file import GetFileParams, get_file
from src.actions.get_file_info import GetFileInfoParams, get_file_info
from src.actions.hunt_file import HuntFileParams, hunt_file
from src.actions.update_zone import UpdateZoneParams, update_zone
from src.actions.list_endpoints import ListEndpointsParams, list_endpoints
from src.actions.unblock_hash import UnblockHashParams, unblock_hash
from src.app import create_cylance_app
from src.asset import Asset
from src.actions.response import CylanceAPIError


@pytest.fixture
def action_peer(tmp_path):
    certificate = tmp_path / "local-ca.pem"
    key = tmp_path / "local-key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-days",
            "1",
            "-subj",
            "/CN=protectapi.cylance.com",
            "-addext",
            "subjectAltName=DNS:protectapi.cylance.com",
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)

    class Handler(BaseHTTPRequestHandler):
        events: ClassVar[list] = []
        conflict = False
        current_list = "GlobalQuarantine"
        listed = True
        generic_status = 200
        generic_body = b"native response text"
        generic_calls: ClassVar[list] = []
        generic_unauthorized_once = False
        token_status = 200
        delete_status = 200
        delete_body: ClassVar[dict | str] = {}
        global_read_status = 200
        global_pages = None
        zone_body: ClassVar[dict] = {}

        def generic_response(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            Handler.generic_calls.append(
                (self.command, self.path, dict(self.headers), body)
            )
            status = (
                401
                if Handler.generic_unauthorized_once and len(Handler.generic_calls) == 1
                else Handler.generic_status
            )
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(Handler.generic_body)))
            if status == 302:
                self.send_header("Location", "https://unapproved.example/never-follow")
            self.end_headers()
            self.wfile.write(Handler.generic_body)

        def do_CONNECT(self):
            assert self.path == "protectapi.cylance.com:443"
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            self.connection = context.wrap_socket(self.connection, server_side=True)
            self.rfile = self.connection.makefile("rb")
            self.wfile = self.connection.makefile("wb")
            self.close_connection = False
            self.handle_one_request()

        def respond(self, status, body):
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self):
            if self.path.startswith("/native/"):
                return self.generic_response()
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            Handler.events.append(("POST", self.path, body))
            if self.path == "/auth/v2/token":
                self.respond(
                    Handler.token_status, {"access_token": "local-fixture-token"}
                )
            else:
                assert self.path == "/globallists/v2"
                self.respond(
                    409 if Handler.conflict else 200,
                    {"undocumented": "conflict"} if Handler.conflict else {},
                )

        def do_DELETE(self):
            if self.path.startswith("/native/"):
                return self.generic_response()
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            Handler.events.append(("DELETE", self.path, body))
            assert self.path == "/globallists/v2"
            assert self.headers["Authorization"] == "Bearer local-fixture-token"
            self.respond(Handler.delete_status, Handler.delete_body)

        def do_GET(self):
            if self.path.startswith("/native/"):
                return self.generic_response()
            Handler.events.append(("GET", self.path, None))
            if self.path.startswith("/devices/v2?"):
                self.respond(
                    200,
                    {
                        "page_items": [
                            {
                                "id": "11111111-1111-4111-8111-111111111111",
                                "name": "offline endpoint",
                                "agent_version": "3.0",
                                "date_first_registered": "2026-01-01",
                                "date_offline": None,
                                "mac_addresses": [],
                                "os_kernel_version": "test kernel",
                                "state": "Offline",
                                "policy": {"id": None, "name": None},
                                "products": [],
                                "ip_addresses": ["127.0.0.1"],
                            }
                        ]
                    },
                )
                return
            requested = (
                "GlobalQuarantine" if "listTypeId=0" in self.path else "GlobalSafe"
            )
            page = int(parse_qs(urlsplit(self.path).query).get("page", ["1"])[0])
            items = (
                [{"sha256": "0" * 64}]
                if Handler.listed and requested == Handler.current_list
                else []
            )
            payload = (
                Handler.global_pages[page]
                if Handler.global_pages
                else {
                    "page_items": items,
                    "page_number": page,
                    "total_pages": 1,
                    "total_number_of_items": len(items),
                }
            )
            self.respond(Handler.global_read_status, payload)

        def do_PUT(self):
            if self.path.startswith("/native/"):
                return self.generic_response()
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            Handler.events.append(("PUT", self.path, body))
            self.respond(200, Handler.zone_body)

        do_PATCH = do_GET
        do_HEAD = do_GET
        do_OPTIONS = do_GET

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    settings = {
        "HTTPS_PROXY": f"http://127.0.0.1:{server.server_port}",
        "https_proxy": f"http://127.0.0.1:{server.server_port}",
        "NO_PROXY": "",
        "no_proxy": "",
        "SSL_CERT_FILE": str(certificate),
    }
    previous = {name: os.environ.get(name) for name in settings}
    os.environ.update(settings)
    app = create_cylance_app()
    asset = Asset(
        tenant_id="fixture-tenant",
        application_id="fixture-application",
        application_secret="local-loopback-signing-fixture-key-32plus",  # pragma: allowlist secret - synthetic loopback signing key
        region_code="North America",
    )
    # Real SDK state, isolated and unencrypted only for this offline fixture.
    asset._auth_state = AssetState(
        app.actions_manager, "auth", "local-action-fixture", encrypted=False
    )
    asset.auth_state.clear()
    try:
        yield Handler, asset, app.soar_client
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_actual_unblock_sends_json_delete_and_post_action_succeeds(action_peer):
    peer, asset, soar = action_peer
    result = unblock_hash(
        UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine"), soar, asset
    )
    assert len(result) == 1
    assert soar.get_message() == "Successfully unblocked hash"
    event = next(event for event in peer.events if event[0] == "DELETE")
    assert event[2] == {"sha256": "0" * 64, "list_type": "GlobalQuarantine"}
    result = block_hash(
        BlockHashParams(
            hash="0" * 64, list_type="GlobalQuarantine", reason="offline fixture"
        ),
        soar,
        asset,
    )
    assert len(result) == 1
    assert soar.get_message() == "Successfully blocked hash"


@pytest.mark.parametrize(
    "current_list,listed",
    [("GlobalQuarantine", True), ("GlobalSafe", True), ("GlobalQuarantine", False)],
)
def test_actual_block_conflict_verifies_state_without_error_envelope(
    action_peer, current_list, listed
):
    peer, asset, soar = action_peer
    peer.conflict = True
    peer.current_list = current_list
    peer.listed = listed
    params = BlockHashParams(
        hash="0" * 64, list_type="GlobalQuarantine", reason="offline fixture"
    )
    if listed and current_list == "GlobalQuarantine":
        assert block_hash(params, soar, asset) == []
        assert soar.get_message() == "Hash is already on the GlobalQuarantine list"
    elif listed:
        with pytest.raises(ActionFailure, match="not the requested GlobalQuarantine"):
            block_hash(params, soar, asset)
    else:
        with pytest.raises(CylanceAPIError) as caught:
            block_hash(params, soar, asset)
        assert caught.value.status_code == 409
    assert any(event[0] == "GET" for event in peer.events)


@pytest.mark.parametrize(
    "action,params_type,fields",
    [
        (
            block_hash,
            BlockHashParams,
            {"list_type": "GlobalQuarantine", "reason": "fixture"},
        ),
        (unblock_hash, UnblockHashParams, {"list_type": "GlobalQuarantine"}),
        (get_file, GetFileParams, {}),
        (get_file_info, GetFileInfoParams, {}),
        (hunt_file, HuntFileParams, {}),
    ],
)
def test_hash_actions_reject_invalid_hash_before_network(
    action_peer, action, params_type, fields
):
    peer, asset, soar = action_peer
    with pytest.raises(ActionFailure, match="SHA-256"):
        action(params_type(hash="../file", **fields), soar, asset)
    assert peer.events == []


@pytest.mark.parametrize("limit", [True, 1.0, "1.5", " 1", 0])
def test_pagination_validates_uncoerced_limits_before_network(action_peer, limit):
    peer, asset, soar = action_peer
    with pytest.raises(ActionFailure, match="non-zero positive integer"):
        list_endpoints(ListEndpointsParams(limit=limit), soar, asset)
    assert peer.events == []


@pytest.mark.parametrize("limit", [None, "", "1", 1])
def test_actual_list_endpoints_preserves_unassigned_policy(action_peer, limit):
    _peer, asset, soar = action_peer
    result = list_endpoints(ListEndpointsParams(limit=limit), soar, asset)
    assert len(result) == 1
    assert result[0].model_dump()["policy"]["id"] is None
    assert result[0].model_dump()["id"] == "11111111-1111-4111-8111-111111111111"
    assert result[0].model_dump()["ip_addresses"] == ["127.0.0.1"]
    assert soar.get_summary().num_endpoints == 1


@pytest.mark.parametrize(
    "status,body",
    [
        (200, b"plain text"),
        (204, b""),
        (403, b"permission denied"),
        (404, b"not JSON"),
        (500, b"<h1>server error</h1>"),
        (302, b"redirect body"),
    ],
)
def test_native_make_request_returns_http_response_without_resource_policy(
    action_peer, status, body
):
    peer, asset, _soar = action_peer
    peer.generic_status = status
    peer.generic_body = body
    result = make_request(
        MakeRequestParams(http_method="GET", endpoint="/native/resource"), asset
    )
    assert result.status_code == status
    assert result.response_body == body.decode()
    assert len(peer.generic_calls) == 1
    assert peer.generic_calls[0][2]["Authorization"] == "Bearer local-fixture-token"


@pytest.mark.parametrize(
    "query", ['{"tag":["one","two"],"empty":""}', "?tag=one&tag=two&empty="]
)
def test_native_make_request_headers_query_and_json_body(action_peer, query):
    peer, asset, _soar = action_peer
    make_request(
        MakeRequestParams(
            http_method="post",
            endpoint="/native/resource",
            headers='{"X-Fixture":"native"}',
            query_parameters=query,
            body='{"value":false}',
            timeout=7,
        ),
        asset,
    )
    method, path, headers, body = peer.generic_calls[0]
    assert method == "POST"
    assert parse_qs(urlsplit(path).query, keep_blank_values=True) == {
        "tag": ["one", "two"],
        "empty": [""],
    }
    assert headers["X-Fixture"] == "native"
    assert json.loads(body) == {"value": False}


def test_native_make_request_empty_body_and_one_auth_retry(action_peer):
    peer, asset, _soar = action_peer
    peer.generic_unauthorized_once = True
    make_request(
        MakeRequestParams(http_method="DELETE", endpoint="/native/resource", body=""),
        asset,
    )
    assert len(peer.generic_calls) == 2
    assert all(call[3] == b"" for call in peer.generic_calls)
    assert len([event for event in peer.events if event[1] == "/auth/v2/token"]) == 2


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://unapproved.example/",
        "//unapproved.example/",
        "/\\unapproved.example/",
        "/native/resource#fragment",
        "native/resource",
        "/native/\nresource",
    ],
)
def test_native_make_request_rejects_external_or_unsafe_endpoints_before_network(
    action_peer, endpoint
):
    peer, asset, _soar = action_peer
    with pytest.raises(ActionFailure, match="Invalid endpoint"):
        make_request(MakeRequestParams(http_method="GET", endpoint=endpoint), asset)
    assert peer.events == []
    assert peer.generic_calls == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"headers": '{"Authorization":"override"}'},
        {"headers": '{"Host":"unapproved.example"}'},
        {"headers": '{"Proxy-Authorization":"override"}'},
        {"headers": '{"X-Fixture":"line\\r\\nbreak"}'},
        {"headers": "[]"},
        {"query_parameters": "[]"},
        {"body": "[]"},
        {"body": "not JSON"},
        {"timeout": 0},
        {"timeout": -1},
        {"http_method": "TRACE"},
    ],
)
def test_native_make_request_rejects_invalid_inputs_before_network(
    action_peer, overrides
):
    peer, asset, _soar = action_peer
    values = {"http_method": "POST", "endpoint": "/native/resource", **overrides}
    with pytest.raises(ActionFailure):
        make_request(MakeRequestParams(**values), asset)
    assert peer.events == []
    assert peer.generic_calls == []


def test_native_make_request_keeps_token_exchange_failure_sanitized(action_peer):
    peer, asset, _soar = action_peer
    peer.token_status = 403
    with pytest.raises(
        ActionFailure, match="Could not generate an access token: HTTP status 403"
    ):
        make_request(
            MakeRequestParams(http_method="GET", endpoint="/native/resource"), asset
        )
    assert peer.generic_calls == []


@pytest.mark.parametrize(
    "listed,current_list",
    [(False, "GlobalQuarantine"), (True, "GlobalSafe"), (True, "GlobalQuarantine")],
)
def test_actual_unblock_404_verifies_requested_list_absence(
    action_peer, listed, current_list
):
    peer, asset, soar = action_peer
    peer.delete_status = 404
    peer.delete_body = "undocumented absence response"
    peer.listed = listed
    peer.current_list = current_list
    params = UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine")
    if listed and current_list == "GlobalQuarantine":
        with pytest.raises(CylanceAPIError) as caught:
            unblock_hash(params, soar, asset)
        assert caught.value.status_code == 404
    else:
        assert unblock_hash(params, soar, asset) == []
        assert soar.get_message() == "Hash is already unblocked"
    reads = [event for event in peer.events if event[0] == "GET"]
    assert len(reads) == 1
    assert "listTypeId=0" in reads[0][1]


def test_actual_unblock_404_fails_when_state_cannot_be_verified(action_peer):
    peer, asset, soar = action_peer
    peer.delete_status = 404
    peer.delete_body = "undocumented vendor response"
    peer.global_read_status = 403
    with pytest.raises(ActionFailure, match="Unable to verify"):
        unblock_hash(
            UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine"), soar, asset
        )
    assert len([event for event in peer.events if event[0] == "GET"]) == 1


@pytest.mark.parametrize(
    "fields,expected_absence",
    [
        ({}, False),
        ({"page_items": None}, False),
        ({"page_items": [], "total_number_of_items": 1}, False),
        ({"page_items": []}, True),
        ({"total_number_of_items": 0}, True),
        ({"page_items": None, "totalNumberOfItems": 0}, True),
    ],
)
def test_generic_404_requires_evidence_of_an_empty_list(
    action_peer, fields, expected_absence
):
    peer, asset, soar = action_peer
    peer.delete_status = 404
    peer.delete_body = {}
    peer.global_pages = {1: {"page_number": 1, "total_pages": 1, **fields}}
    params = UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine")
    if expected_absence:
        assert unblock_hash(params, soar, asset) == []
        assert soar.get_message() == "Hash is already unblocked"
    else:
        with pytest.raises(ActionFailure, match="Unable to verify"):
            unblock_hash(params, soar, asset)


def test_actual_unblock_rejects_invalid_list_type_before_network(action_peer):
    peer, asset, soar = action_peer
    with pytest.raises(ActionFailure, match="Invalid list_type"):
        unblock_hash(UnblockHashParams(hash="0" * 64, list_type="invalid"), soar, asset)
    assert peer.events == []


@pytest.mark.parametrize(
    "body",
    [
        "There's no entry for this threat",
        {"message": "There's no entry for this threat"},
    ],
)
def test_explicit_absence_does_not_require_list_permission(action_peer, body):
    peer, asset, soar = action_peer
    peer.delete_status = 404
    peer.delete_body = body
    peer.global_read_status = 403
    assert (
        unblock_hash(
            UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine"), soar, asset
        )
        == []
    )
    assert not any(event[0] == "GET" for event in peer.events)


def test_generic_404_does_not_hide_hash_on_later_short_page(action_peer):
    peer, asset, soar = action_peer
    peer.delete_status = 404
    peer.delete_body = {}
    peer.global_pages = {
        1: {
            "page_items": [{"sha256": "1" * 64}],
            "page_number": 1,
            "total_pages": 2,
            "total_number_of_items": 2,
        },
        2: {
            "page_items": [{"sha256": "0" * 64}],
            "page_number": 2,
            "total_pages": 2,
            "total_number_of_items": 2,
        },
    }
    with pytest.raises(CylanceAPIError):
        unblock_hash(
            UnblockHashParams(hash="0" * 64, list_type="GlobalQuarantine"), soar, asset
        )
    assert len([event for event in peer.events if event[0] == "GET"]) == 2


def test_make_request_requires_tls_and_preserves_both_query_sources(action_peer):
    peer, asset, _soar = action_peer
    with pytest.raises(ActionFailure, match="Certificate verification"):
        make_request(
            MakeRequestParams(
                http_method="GET", endpoint="/native/query", verify_ssl=False
            ),
            asset,
        )
    assert peer.events == []
    make_request(
        MakeRequestParams(
            http_method="GET",
            endpoint="/native/query?tag=inline&empty=",
            query_parameters="tag=separate",
        ),
        asset,
    )
    assert parse_qs(
        urlsplit(peer.generic_calls[0][1]).query, keep_blank_values=True
    ) == {"tag": ["inline", "separate"], "empty": [""]}


@pytest.mark.parametrize(
    "label,expected",
    [
        (None, "None"),
        ("Admin Tool", "AdminTool"),
        ("Commerical Software", "CommercialSoftware"),
    ],
)
def test_block_category_default_and_labels_on_wire(action_peer, label, expected):
    peer, asset, soar = action_peer
    values = {} if label is None else {"category": label}
    block_hash(
        BlockHashParams(
            hash="0" * 64, reason="synthetic", list_type="GlobalSafe", **values
        ),
        soar,
        asset,
    )
    assert peer.events[-1][2]["category"] == expected


@pytest.mark.parametrize("payload", [{}, {"name": "changed"}, {"policy_id": None}])
def test_zone_success_preserves_only_supplied_response_fields(action_peer, payload):
    peer, asset, soar = action_peer
    peer.zone_body = payload
    result = update_zone(
        UpdateZoneParams(
            unique_zone_id="11111111-1111-4111-8111-111111111111",
            name="changed",
            policy_id="22222222-2222-4222-8222-222222222222",
            criticality="Low",
        ),
        soar,
        asset,
    )
    assert result.get_status()
    assert result.get_data() == [payload]


@pytest.mark.parametrize(
    "usable_fields,expected_rows",
    [
        ({}, []),
        (
            {
                "criticality": "Low",
                "policy_id": None,
                "receipt": {"status": "accepted"},
            },
            [
                {
                    "criticality": "Low",
                    "policy_id": None,
                    "receipt": {"status": "accepted"},
                }
            ],
        ),
    ],
)
def test_zone_metadata_failure_omits_only_invalid_fields(
    action_peer, usable_fields, expected_rows
):
    peer, asset, soar = action_peer
    peer.zone_body = {"name": {"unexpected": True}, **usable_fields}
    result = update_zone(
        UpdateZoneParams(
            unique_zone_id="11111111-1111-4111-8111-111111111111",
            name="changed",
            policy_id="22222222-2222-4222-8222-222222222222",
            criticality="Low",
        ),
        soar,
        asset,
    )
    assert result.get_status()
    assert result.get_data() == expected_rows
    assert "invalid response metadata was omitted" in result.get_message()
    assert any(event[0] == "PUT" for event in peer.events)
