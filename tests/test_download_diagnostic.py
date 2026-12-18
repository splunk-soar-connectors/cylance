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
"""Download rejection diagnostics must never echo signed URL contents."""

import pytest
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from soar_sdk.exceptions import ActionFailure

from src.actions.get_file import (
    allowed_download_url,
    download_to_vault,
    download_archive,
)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://private-user:private-password@download.example:443/private-path?secret-query#private-fragment",  # pragma: allowlist secret - synthetic redaction test
            "scheme=https, hostname=download.example, port=443",
        ),
        (
            "https://download.example/private-path?secret-query",
            "scheme=https, hostname=download.example, port=443",
        ),
        (
            "https://download.example:invalid/private-path?secret-query",
            "malformed origin",
        ),
        ("https://[broken/private-path?secret-query", "malformed origin"),
    ],
)
def test_rejected_download_reports_only_origin(url, expected):
    with pytest.raises(ActionFailure) as error:
        download_to_vault(url, "https://protectapi.cylance.com", "unused", None)
    message = str(error.value)
    assert expected in message
    for secret in (
        "private-user",
        "private-password",
        "private-path",
        "secret-query",
        "private-fragment",
    ):
        assert secret not in message


@pytest.mark.parametrize(
    "url",
    [
        "https://cylanceephemeralfilestore.s3.amazonaws.com/sample.zip?signature=fixture",
        "https://cylanceephemeralfilestore.s3.amazonaws.com:443/sample.zip",
        "https://protectapi.cylance.com/sample.zip",
    ],
)
def test_download_policy_accepts_only_documented_origins(url):
    assert allowed_download_url(url, "https://protectapi.cylance.com")


@pytest.mark.parametrize(
    "url",
    [
        "http://cylanceephemeralfilestore.s3.amazonaws.com/sample.zip",
        "https://cylanceephemeralfilestore.s3.amazonaws.com:444/sample.zip",
        "https://cylanceephemeralfilestore.s3.amazonaws.com.evil.example/sample.zip",
        "https://cylanceephemeralfilestore.s3.amazonaws.com@evil.example/sample.zip",
        "https://user@cylanceephemeralfilestore.s3.amazonaws.com/sample.zip",
        "https://otherbucket.s3.amazonaws.com/sample.zip",
        "https://127.0.0.1/sample.zip",
        "https://169.254.169.254/sample.zip",
        "https://[::1]/sample.zip",
    ],
)
def test_download_policy_rejects_confused_or_unapproved_origins(url):
    assert not allowed_download_url(url, "https://protectapi.cylance.com")


@pytest.mark.parametrize("declared_length", [True, False])
def test_download_byte_limit_is_enforced_with_and_without_content_length(
    tmp_path, declared_length
):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            if declared_length:
                self.send_header("Content-Length", "64")
            self.end_headers()
            self.wfile.write(b"x" * 64)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with pytest.raises(ActionFailure, match="byte limit"):
            download_archive(
                f"http://127.0.0.1:{server.server_port}/download",
                tmp_path / "archive.zip",
                max_bytes=32,
            )
        download_archive(
            f"http://127.0.0.1:{server.server_port}/download",
            tmp_path / "small.zip",
            max_bytes=128,
        )
        assert (tmp_path / "small.zip").read_bytes() == b"x" * 64
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


@pytest.mark.parametrize("value", [None, "", 7, {}, []])
def test_invalid_download_url_metadata_fails_actionably(value):
    with pytest.raises(ActionFailure, match="missing or invalid"):
        download_to_vault(value, "https://protectapi.cylance.com", "0" * 64, None)
