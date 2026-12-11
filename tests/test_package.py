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
"""Verify the built validation artifact's identity and runtime entrypoint files."""

from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.params import MakeRequestParams
from soar_sdk.meta.actions import ActionMeta
from src.app import create_cylance_app
from src.actions.unblock_hash import UnblockHashOutput

import json
import tarfile
import tomllib
from pathlib import Path

import pytest


def test_built_package_version_and_entrypoint():
    root = Path(__file__).resolve().parents[1]
    metadata = tomllib.loads((root / "pyproject.toml").read_text())
    artifact = root / "CylancePROTECT.tgz"
    if not artifact.exists():
        pytest.skip("Build the SDK package before checking artifact contents")
    with tarfile.open(artifact) as archive:
        names = set(archive.getnames())
        assert "CylancePROTECT/src/__init__.py" in names
        assert "CylancePROTECT/src/app.py" in names
        with archive.extractfile("CylancePROTECT/manifest.json") as stream:
            manifest = json.load(stream)
    assert manifest["app_version"] == metadata["project"]["version"]
    assert manifest["main_module"] == "src.app:app"
    assert manifest["appid"] == "e297b2aa-e103-4cc3-8cd9-14ee75d60308"


def test_packaged_native_table_contract():
    root = Path(__file__).resolve().parents[1]
    artifact = root / "CylancePROTECT.tgz"
    if not artifact.exists():
        pytest.skip("Build the SDK package before checking native widget metadata")
    expected = json.loads(
        (root / "tests/fixtures/table_column_labels.json").read_text()
    )
    with tarfile.open(artifact) as archive:
        names = set(archive.getnames())
        assert not any(
            "/src/views/" in name or name.endswith("legacy_table.html")
            for name in names
        )
        with archive.extractfile("CylancePROTECT/manifest.json") as stream:
            manifest = json.load(stream)
    for identifier, columns in expected.items():
        action = next(a for a in manifest["actions"] if a["identifier"] == identifier)
        assert action["render"] == {"type": "table"}
        actual = {
            field["data_path"]: field["column_name"]
            for field in action["output"]
            if "column_name" in field
        }
        assert actual == columns
        ordered = [
            field["column_order"]
            for field in action["output"]
            if "column_name" in field
        ]
        assert ordered == list(range(len(columns)))
        assert any(
            field["data_path"] == "action_result.status" for field in action["output"]
        )


def test_native_registration_has_no_html_view_or_synthetic_data():
    app = create_cylance_app()
    expected = json.loads(
        (Path(__file__).parent / "fixtures/table_column_labels.json").read_text()
    )
    for identifier in expected:
        action = app.get_actions()[identifier]
        metadata = action.meta.model_dump()
        assert metadata["render"] == {"type": "table"}
        assert action.meta.view_handler is None
        assert isinstance(json.loads(json.dumps(metadata["output"])), list)
    result = UnblockHashOutput(sha256="public fixture", source="vendor field")
    assert result.model_dump() == {"sha256": "public fixture", "source": "vendor field"}


def test_native_make_request_registration_and_packaged_contract():
    app = create_cylance_app()
    action = app.get_actions()["make_request"]

    assert action.meta.parameters is MakeRequestParams
    assert action.meta.output is MakeRequestOutput
    artifact = Path(__file__).resolve().parents[1] / "CylancePROTECT.tgz"
    if not artifact.exists():
        pytest.skip("Build the SDK package before checking make request manifest")
    with (
        tarfile.open(artifact) as archive,
        archive.extractfile("CylancePROTECT/manifest.json") as stream,
    ):
        manifest = json.load(stream)
    native = [
        item for item in manifest["actions"] if item["identifier"] == "make_request"
    ]
    assert len(native) == 1
    assert native[0]["action"] == "make request"
    assert set(native[0]["parameters"]) == set(MakeRequestParams.model_fields)
    assert {
        field["data_path"]
        for field in native[0]["output"]
        if field["data_path"].startswith("action_result.data.")
    } == {"action_result.data.*.status_code", "action_result.data.*.response_body"}


def test_ip_table_workaround_changes_only_two_column_paths():
    app = create_cylance_app()
    for identifier, action in app.get_actions().items():
        native = ActionMeta(**dict(action.meta)).model_dump()
        actual = action.meta.model_dump()
        if identifier not in {"list_endpoints", "hunt_file"}:
            assert actual == native
            continue
        leaf_path = "action_result.data.*.ip_addresses.*"
        native_leaf = next(f for f in native["output"] if f["data_path"] == leaf_path)
        expected_column = {
            "data_path": "action_result.data.*.ip_addresses",
            "data_type": "string",
            "column_name": native_leaf.pop("column_name"),
            "column_order": native_leaf.pop("column_order"),
        }
        native["output"].insert(
            native["output"].index(native_leaf) + 1, expected_column
        )
        assert actual == native
        assert action.meta.model_dump() == actual
