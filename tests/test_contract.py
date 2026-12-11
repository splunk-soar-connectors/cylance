from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import httpx2
from src.asset import Asset
from src.actions.get_file import GetFileSummary
from src.actions.response import validate_api_response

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
import hashlib
from zipfile import ZipFile
import pytest
from soar_sdk.exceptions import ActionFailure
from src.app import create_cylance_app
from src.actions.get_file import allowed_download_url, extract_archive
from src.actions._validators import normalize_uuid, validate_limit, validate_sha256


def test_registration():
    app = create_cylance_app()
    assert app.app_meta_info["name"] == "CylancePROTECT"
    assert app.app_meta_info["python_version"] == "3.13"
    assert len(app.get_actions()) == 14
    for identifier, name in [
        ("get_threats", "list threats"),
        ("get_policies", "list policies"),
        ("get_zones", "list zones"),
    ]:
        assert app.get_actions()[identifier].meta.action == name
    assert set(app.get_actions()["get_system_info"].meta.summary_type.model_fields) == {
        "id",
        "is_safe",
    }


def test_secret_and_filename():
    assert Asset.model_fields["application_secret"].json_schema_extra["sensitive"]
    assert not (GetFileSummary.model_fields["name"].json_schema_extra or {}).get(
        "cef_types"
    )


@pytest.mark.parametrize("value", [0, -1, "1.5", "../devices", True])
def test_invalid_limits(value):
    with pytest.raises(ValueError, match=r".+"):
        validate_limit(value)


def test_valid_limits_and_uuid():
    assert validate_limit(None) is None
    assert validate_limit("") is None
    assert validate_limit(200) == 200
    assert (
        normalize_uuid("550E8400-E29B-41D4-A716-446655440000")
        == "550e8400-e29b-41d4-a716-446655440000"
    )
    with pytest.raises(ValueError, match=r".+"):
        normalize_uuid("../../users/v2")


@pytest.mark.parametrize(
    "url",
    [
        "http://protectapi.cylance.com/file",
        "https://evil.example/file",
        "https://protectapi.cylance.com:444/file",
        "https://user@protectapi.cylance.com/file",
    ],
)
def test_download_restrictions(url):
    assert not allowed_download_url(url, "https://protectapi.cylance.com")


def test_archive_digest_and_filename(tmp_path):
    archive = tmp_path / "archive.zip"
    contents = b"local regression fixture"
    with ZipFile(archive, "w") as output:
        output.writestr("sample.bin", contents)
    result = extract_archive(archive, tmp_path, hashlib.sha256(contents).hexdigest())
    assert result.name == "sample.bin"
    assert result.read_bytes() == contents
    with pytest.raises(ActionFailure, match="SHA-256"):
        extract_archive(archive, tmp_path, "0" * 64)


def test_archive_paths_and_member_count(tmp_path):
    for names in (["../escaped"], ["one", "two"]):
        archive = tmp_path / "unsafe.zip"
        with ZipFile(archive, "w") as output:
            for name in names:
                output.writestr(name, b"fixture")
        with pytest.raises(ActionFailure):
            extract_archive(archive, tmp_path, "0" * 64)


def test_real_http_response_boundaries():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            cases = {
                "/ok": (200, "application/json", b'{"page_items": []}'),
                "/empty": (401, "text/plain", b""),
                "/html": (502, "text/html", b"<h1>Gateway unavailable</h1>"),
                "/invalid": (200, "application/json", b"not JSON"),
            }
            status, content_type, body = cases[self.path]
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        response = httpx2.get(base + "/ok", timeout=2)
        validate_api_response(response)
        assert response.json() == {"page_items": []}
        for path, expected in [
            ("/html", "HTTP status 502"),
            ("/invalid", "invalid JSON response"),
        ]:
            with pytest.raises(ActionFailure, match=expected):
                validate_api_response(httpx2.get(base + path, timeout=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_archive_filename_collision_and_extracted_size_bound(tmp_path):
    archive = tmp_path / "download.zip"
    contents = b"benign file contents" * 100000
    with ZipFile(archive, "w") as output:
        output.writestr("download.zip", contents)
    original = archive.read_bytes()
    extracted = extract_archive(archive, tmp_path, hashlib.sha256(contents).hexdigest())
    assert extracted != archive
    assert extracted.read_bytes() == contents
    assert archive.read_bytes() == original
    with pytest.raises(ActionFailure, match="byte limit"):
        extract_archive(
            archive, tmp_path, hashlib.sha256(contents).hexdigest(), max_bytes=10
        )


@pytest.mark.parametrize("value", ["", "0" * 63, "0" * 65, "g" * 64, "../file"])
def test_sha256_guard_rejects_invalid_identifiers(value):
    with pytest.raises(ValueError, match="SHA-256"):
        validate_sha256(value)
