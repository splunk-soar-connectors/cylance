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
"""Exercise response policy over real HTTPX2 loopback traffic, without mocks."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src.actions.pagination import paginate
from src.actions.response import get_api_payload, validate_api_response
import contextlib


@pytest.fixture
def api_server():
    class Handler(BaseHTTPRequestHandler):
        status = 200
        body = b"{}"
        delay = 0
        requests = 0
        pages = None

        def do_GET(self):
            Handler.requests += 1
            time.sleep(Handler.delay)
            self.send_response(Handler.status)
            self.end_headers()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                if Handler.pages is None:
                    self.wfile.write(Handler.body)
                else:
                    page = int(
                        parse_qs(urlsplit(self.path).query).get("page", ["1"])[0]
                    )
                    self.wfile.write(json.dumps(Handler.pages[page]).encode())

        do_POST = do_GET
        do_DELETE = do_GET
        do_PUT = do_GET

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx2.Client(
            base_url=f"http://127.0.0.1:{server.server_port}",
            event_hooks={"response": [validate_api_response]},
            timeout=1,
        ) as client:
            yield client, Handler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize(
    "status,guidance",
    [
        (400, "parameters"),
        (403, "permissions"),
        (404, "identifier"),
        (409, "conflicts"),
        (429, "wait 60 seconds"),
        (500, "server error"),
        (501, "not implemented"),
        (502, "HTTP status502"),
    ],
)
def test_status_policy_sanitized_no_automatic_replay(api_server, status, guidance):
    client, handler = api_server
    handler.status = status
    handler.body = b'{"secret":"private-payload https://secret.invalid/path?token=private"}'  # pragma: allowlist secret - synthetic response fixture
    with pytest.raises(ActionFailure) as caught:
        client.get("/devices/v2")
    message = str(caught.value)
    assert f"HTTP status {status}" in message
    assert guidance.replace("status502", "status 502") in message
    assert "private" not in message
    assert "https://" not in message
    assert handler.requests == 1


@pytest.mark.parametrize(
    "body", [b"not JSON", b"<html>private</html>", b"[]", b"null", b'"private"', b""]
)
def test_reads_reject_missing_or_nonobject_json(api_server, body):
    client, handler = api_server
    handler.body = body
    with pytest.raises(ActionFailure):
        client.get("/devices/v2")


@pytest.mark.parametrize(
    "method,path",
    [
        ("post", "/globallists/v2"),
        ("delete", "/globallists/v2"),
        ("put", "/zones/v2/fixture-id"),
    ],
)
@pytest.mark.parametrize("status", [200, 204])
def test_empty_mutation_compatibility(api_server, method, path, status):
    client, handler = api_server
    handler.status = status
    handler.body = b""
    assert getattr(client, method)(path).status_code == status


@pytest.mark.parametrize(
    "method,phrase",
    [
        ("post", "There's already an entry for this threat"),
        ("delete", "There's no entry for this threat"),
    ],
)
def test_only_exact_structured_verb_specific_idempotency(api_server, method, phrase):
    client, handler = api_server
    handler.status = 400
    for body, recognized in [
        (json.dumps({"nested": [{"message": phrase}]}).encode(), True),
        (json.dumps(phrase).encode(), True),
        (f"<html>{phrase}</html>".encode(), False),
        (json.dumps({"message": phrase + " private"}).encode(), False),
    ]:
        handler.body = body
        with pytest.raises(ActionFailure) as caught:
            getattr(client, method)("/globallists/v2")
        assert (phrase in str(caught.value)) == recognized
        assert "private" not in str(caught.value)
    handler.body = json.dumps({"message": phrase}).encode()
    with pytest.raises(ActionFailure) as caught:
        client.get("/globallists/v2")
    assert phrase not in str(caught.value)
    handler.status = 403
    with pytest.raises(ActionFailure, match="permissions"):
        getattr(client, method)("/globallists/v2")


@pytest.mark.parametrize(
    "payload",
    [{"page_items": {}}, {"page_items": ["invalid"]}],
)
def test_pagination_rejects_invalid_collection(api_server, payload):
    client, handler = api_server
    handler.body = json.dumps(payload).encode()
    with pytest.raises(ActionFailure, match="page_items"):
        paginate(client, "/devices/v2")


def test_pagination_reuses_rows_from_the_validated_response(api_server):
    client, handler = api_server
    handler.body = b'{"page_items":[{"name":"fixture"}]}'
    validated_rows = []

    def capture_rows(response):
        validated_rows.extend(get_api_payload(response)["page_items"])

    client.event_hooks["response"].append(capture_rows)
    rows = paginate(client, "/devices/v2")
    assert len(rows) == len(validated_rows) == 1
    assert rows[0] is validated_rows[0]


def test_valid_empty_page_and_actual_transport_timeout(api_server):
    client, handler = api_server
    handler.body = b'{"page_items":[]}'
    assert paginate(client, "/devices/v2") == []
    handler.delay = 0.1
    with pytest.raises(httpx2.TimeoutException):
        client.get("/devices/v2", timeout=0.01)


@pytest.mark.parametrize("payload", [{}, {"page_items": None}, {"page_items": []}])
def test_legacy_empty_pages_are_accepted_without_advertised_later_pages(
    api_server, payload
):
    client, handler = api_server
    handler.body = json.dumps(payload).encode()
    assert paginate(client, "/devices/v2") == []
    with pytest.raises(
        ActionFailure, match=r"verification page|complete pagination metadata"
    ):
        paginate(client, "/globallists/v2", require_complete=True)


def test_short_pages_follow_advertised_pages_and_verify_completeness(api_server):
    client, handler = api_server
    handler.pages = {
        1: {
            "page_items": [{"sha256": "0" * 64}],
            "page_number": 1,
            "total_pages": 2,
            "total_number_of_items": 2,
        },
        2: {
            "page_items": [{"sha256": "1" * 64}],
            "page_number": 2,
            "total_pages": 2,
            "total_number_of_items": 2,
        },
    }
    assert [
        row["sha256"]
        for row in paginate(client, "/globallists/v2", require_complete=True)
    ] == ["0" * 64, "1" * 64]
    assert handler.requests == 2
    handler.pages[2]["page_number"] = 1
    with pytest.raises(ActionFailure, match="requested page"):
        paginate(client, "/globallists/v2", require_complete=True)


def test_empty_page_before_advertised_last_page_fails_closed(api_server):
    client, handler = api_server
    handler.body = b'{"page_items":null,"page_number":1,"total_pages":2}'
    with pytest.raises(ActionFailure, match="empty page before"):
        paginate(client, "/globallists/v2", require_complete=True)


def test_connectivity_allows_bodyless_200_but_other_reads_do_not(api_server):
    client, handler = api_server
    handler.body = b""
    assert client.get("/users/v2").status_code == 200
    with pytest.raises(ActionFailure, match="empty response"):
        client.get("/devices/v2")


@pytest.mark.parametrize(
    "rows",
    [[{}], [{"sha256": "invalid"}], [{"sha256": "0" * 64}, {"sha256": "0" * 64}]],
)
def test_absence_verification_rejects_unusable_or_duplicate_hash_rows(api_server, rows):
    client, handler = api_server
    handler.body = json.dumps(
        {
            "page_items": rows,
            "page_number": 1,
            "total_pages": 1,
            "total_number_of_items": len(rows),
        }
    ).encode()
    with pytest.raises(ActionFailure, match="hash"):
        paginate(client, "/globallists/v2", require_complete=True)
