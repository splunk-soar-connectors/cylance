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
"""Validate declared fields without dropping additional vendor response data."""

import pytest
from pydantic import ValidationError
from soar_sdk.exceptions import ActionFailure

from src.actions._validators import normalize_numeric_score

from src.actions.block_hash import BlockHashOutput
from src.actions.unblock_hash import UnblockHashOutput
from src.actions.update_zone import UpdateZoneOutput
from src.actions.list_endpoints import ListEndpointsOutput
from src.actions.get_zones import ListZonesOutput
from src.actions.get_global_list import GetGlobalListOutput
from src.actions.get_system_info import GetSystemInfoOutput
from src.actions.get_file_info import GetFileInfoOutput, normalize_quarantine_spelling

from src.actions.get_policies import ListPoliciesOutput, GetPoliciesSummary
from src.actions.get_threats import ListThreatsOutput, GetThreatsSummary
from src.actions.hunt_file import HuntFileOutput, HuntFileSummary
from src.actions.list_endpoints import ListEndpointsSummary
from src.actions.get_global_list import GetGlobalListSummary
from src.actions.get_zones import GetZonesSummary
from src.actions.get_file import GetFileSummary


def endpoint():
    return {
        "id": "11111111-1111-4111-8111-111111111111",
        "name": "synthetic endpoint",
        "agent_version": "3.0",
        "date_first_registered": "2026-01-01",
        "date_offline": None,
        "os_kernel_version": "test kernel",
        "state": "Offline",
        "ip_addresses": ["192.0.2.1", "2001:db8::1"],
        "mac_addresses": ["00-00-5E-00-53-01"],
        "policy": {"id": None, "name": None, "vendor_policy_field": {"enabled": True}},
        "products": [
            {"name": "protect", "status": "Online", "version": "3.0", "vendor_build": 1}
        ],
        "vendor_endpoint_field": {"values": [1, None, "value"]},
    }


def test_endpoint_preserves_nested_vendor_fields_and_address_lists():
    payload = endpoint()
    result = ListEndpointsOutput(**payload).model_dump(by_alias=True)
    for field in payload:
        assert result[field] == payload[field]


@pytest.mark.parametrize("value", ["192.0.2.1", [1], {"address": "192.0.2.1"}])
def test_endpoint_retains_unexpected_vendor_address_shapes(value):
    payload = endpoint()
    payload["ip_addresses"] = value
    assert ListEndpointsOutput(**payload).model_dump() == payload


def test_endpoint_retains_unexpected_nested_vendor_data():
    payload = endpoint()
    payload["policy"]["name"] = {"label": "nested fixture"}
    assert ListEndpointsOutput(**payload).model_dump() == payload


@pytest.mark.parametrize("model", [BlockHashOutput, UnblockHashOutput])
def test_global_list_mutations_preserve_empty_and_unspecified_vendor_objects(model):
    assert model().model_dump() == {}
    response = {"request_id": "synthetic-request", "vendor": {"accepted": True}}
    assert model(**response).model_dump() == response


def test_update_zone_model_preserves_supplied_fields_and_extras():
    response = {
        "name": "synthetic zone",
        "criticality": "Normal",
        "policy_id": None,
        "revision": 3,
    }
    assert UpdateZoneOutput(**response).model_dump() == response
    assert UpdateZoneOutput().model_dump() == {}


def test_zone_rule_id_preserves_null_and_vendor_variants():
    payload = zone()
    assert ListZonesOutput(**payload).zone_rule_id is None
    payload["zone_rule_id"] = {"variant": True}
    assert ListZonesOutput(**payload).model_dump() == payload


def test_list_zones_preserves_null_and_vendor_policy_id_types():
    payload = zone()
    assert ListZonesOutput(**payload).model_dump()["policy_id"] == payload["policy_id"]
    assert (
        ListZonesOutput(**{**payload, "policy_id": None}).model_dump()["policy_id"]
        is None
    )
    for value in (False, 1, {}):
        assert (
            ListZonesOutput(**{**payload, "policy_id": value}).model_dump()["policy_id"]
            is value
        )


def test_global_list_accepts_observed_null_scores_and_preserves_extra_fields():
    payload = global_list_item()
    result = GetGlobalListOutput(**payload)
    data = result.model_dump()
    assert data["av_industry"] is None
    assert data["cylance_score"] is None
    assert data["family"] is None


def test_global_list_normalizes_quoted_scores_before_constructing_output():
    payload = global_list_item()
    payload["cylance_score"] = "-1"
    assert (
        GetGlobalListOutput(
            **normalize_numeric_score(payload, nullable=True)
        ).model_dump()["cylance_score"]
        == -1.0
    )
    assert payload["cylance_score"] == "-1"
    for invalid in (True, {}, "invalid", "NaN", "Infinity"):
        with pytest.raises(ActionFailure, match="numeric Cylance score"):
            normalize_numeric_score(
                {**payload, "cylance_score": invalid}, nullable=True
            )


def test_device_models_accept_observed_nullable_metadata():
    payload = endpoint()
    payload["products"][0]["status"] = None
    payload["date_offline"] = None
    assert ListEndpointsOutput(**payload).model_dump()["products"][0]["status"] is None
    payload.update(
        update_type=None,
        last_logged_in_user=None,
        date_last_modified="2026-01-01",
        os_version="test OS",
        background_detection=False,
        distinguished_name="",
        host_name="synthetic-host",
        is_safe=True,
        update_available=False,
    )
    result = GetSystemInfoOutput(**payload).model_dump()
    assert result["update_type"] is None
    assert result["date_offline"] is None
    assert result["last_logged_in_user"] is None


@pytest.mark.parametrize("score", [None, 0, 25.5])
def test_threat_antivirus_score_is_nullable_numeric_and_extras_survive(score):
    payload = file_info()
    payload["av_industry"] = score
    result = GetFileInfoOutput(**payload)
    assert result.model_dump()["av_industry"] == score
    assert result.model_dump()["family"] is None


def zone():
    return dict(
        name="synthetic zone",
        criticality="Normal",
        id="11111111-1111-4111-8111-111111111111",
        policy_id="22222222-2222-4222-8222-222222222222",
        date_created="2026-01-01",
        date_modified="2026-01-01",
        update_type="Production",
        zone_rule_id=None,
    )


def global_list_item():
    return dict(
        name="synthetic.bin",
        sha256="0" * 64,
        md5="0" * 32,
        cylance_score=None,
        classification="Unknown",
        sub_classification="None",
        added="2026-01-01",
        added_by="11111111-1111-4111-8111-111111111111",
        av_industry=None,
        category="None",
        list_type="GlobalQuarantine",
        reason="synthetic fixture",
        family=None,
    )


def file_info():
    return dict(
        name="synthetic.bin",
        sha256="0" * 64,
        md5="0" * 32,
        cylance_score=-1.0,
        classification="Malware",
        sub_classification="Trojan",
        auto_run=False,
        av_industry=None,
        cert_issuer="",
        cert_publisher="",
        cert_timestamp="0001-01-01T00:00:00",
        global_quarantined=True,
        file_size=135301,
        running=False,
        safelisted=False,
        signed=False,
        unique_to_cylance=False,
        detected_by="File Watcher",
        family=None,
    )


def policy():
    return dict(
        id="11111111-1111-4111-8111-111111111111",
        name="synthetic policy",
        zone_count=0,
        device_count=1,
        date_added="2026-01-01",
        date_modified="2026-01-01",
    )


def threat():
    return dict(
        name="synthetic.bin",
        sha256="0" * 64,
        cylance_score=-1.0,
        classification="Malware",
        sub_classification="Trojan",
        date_found="2026-01-01",
        file_path="/synthetic/file.bin",
        file_status="Quarantined",
    )


def hunt_result():
    return dict(
        id="11111111-1111-4111-8111-111111111111",
        name="synthetic endpoint",
        ip_addresses=["192.0.2.1"],
        mac_addresses=[],
        file_path="/synthetic/file.bin",
        policy_id=None,
        agent_version="3.0",
        date_found="2026-01-01",
        file_status="Quarantined",
        state="Offline",
    )


def system_info():
    return dict(
        **endpoint(),
        os_version="test OS",
        background_detection=False,
        date_last_modified="2026-01-01",
        distinguished_name="",
        host_name="synthetic-host",
        is_safe=True,
        last_logged_in_user=None,
        update_available=False,
        update_type=None,
    )


@pytest.mark.parametrize(
    "model,payload_factory,identity",
    [
        (ListEndpointsOutput, endpoint, "id"),
        (GetSystemInfoOutput, system_info, "id"),
        (GetFileInfoOutput, file_info, "sha256"),
        (GetGlobalListOutput, global_list_item, "sha256"),
        (ListZonesOutput, zone, "id"),
        (ListPoliciesOutput, policy, "id"),
        (ListThreatsOutput, threat, "sha256"),
        (HuntFileOutput, hunt_result, "id"),
    ],
)
def test_read_outputs_keep_usable_rows_with_missing_fields_and_vendor_extras(
    model, payload_factory, identity
):
    payload = payload_factory()
    payload["future_vendor_field"] = {"values": [1, None]}
    assert (
        model(**payload).model_dump()["future_vendor_field"]
        == payload["future_vendor_field"]
    )
    del payload[identity]
    assert model(**payload).model_dump() == payload


@pytest.mark.parametrize(
    "field,value", [("is_safe", "true"), ("background_detection", 1)]
)
def test_system_info_preserves_vendor_boolean_field_values(field, value):
    payload = system_info()
    payload[field] = value
    assert GetSystemInfoOutput(**payload).model_dump()[field] == value


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_count", True),
        ("device_count", "1"),
        ("device_count", 1.5),
        ("zone_count", -1),
    ],
)
def test_policy_output_preserves_vendor_count_values(field, value):
    payload = policy()
    payload[field] = value
    assert ListPoliciesOutput(**payload).model_dump()[field] == value


@pytest.mark.parametrize(
    "field,value",
    [
        ("file_size", -1),
        ("file_size", 1.5),
        ("file_size", True),
        ("cylance_score", "-0.5"),
    ],
)
def test_file_info_preserves_vendor_size_and_score_values(field, value):
    payload = file_info()
    payload[field] = value
    assert GetFileInfoOutput(**payload).model_dump()[field] == value


@pytest.mark.parametrize(
    "model,field",
    [
        (ListEndpointsSummary, "num_endpoints"),
        (GetGlobalListSummary, "num_items"),
        (GetZonesSummary, "num_zones"),
        (GetPoliciesSummary, "num_policies"),
        (GetThreatsSummary, "num_threats"),
        (HuntFileSummary, "num_items"),
    ],
)
def test_computed_counts_require_nonnegative_integers(model, field):
    assert model(**{field: 0}).model_dump() == {field: 0}
    for value in (1.5, -1):
        with pytest.raises(ValidationError):
            model(**{field: value})


def test_download_summary_serializes_the_vault_result():
    expected = {"name": "synthetic.bin", "size": 0, "vault_id": "synthetic-vault-id"}
    assert GetFileSummary(**expected).model_dump() == expected
    with pytest.raises(ValidationError):
        GetFileSummary(**{**expected, "size": -1})


def test_system_info_accepts_observed_null_modification_date_without_coercion():
    payload = system_info()
    payload["date_last_modified"] = None
    assert GetSystemInfoOutput(**payload).model_dump()["date_last_modified"] is None
    payload["date_last_modified"] = "2026-01-01T00:00:00"
    assert (
        GetSystemInfoOutput(**payload).date_last_modified
        == payload["date_last_modified"]
    )
    for invalid in (False, 123, {}, []):
        payload["date_last_modified"] = invalid
        assert (
            GetSystemInfoOutput(**payload).model_dump()["date_last_modified"] == invalid
        )


@pytest.mark.parametrize("flag", [True, False])
def test_file_info_preserves_supplied_quarantine_alias_with_canonical_output(flag):
    payload = file_info()
    assert "global_quarantine" not in normalize_quarantine_spelling(payload)
    payload.pop("global_quarantined")
    payload["global_quarantine"] = flag
    result = GetFileInfoOutput(**normalize_quarantine_spelling(payload)).model_dump()
    assert result["global_quarantined"] is flag
    assert result["global_quarantine"] is flag
    assert (
        normalize_quarantine_spelling({**payload, "global_quarantined": flag}) == result
    )
    with pytest.raises(ActionFailure, match="Conflicting"):
        normalize_quarantine_spelling({**payload, "global_quarantined": not flag})
    with pytest.raises(ActionFailure, match="Conflicting"):
        normalize_quarantine_spelling({**payload, "global_quarantined": 1})
    with pytest.raises(ActionFailure, match="Invalid global quarantine flag"):
        normalize_quarantine_spelling({**payload, "global_quarantine": "true"})


def test_threat_normalizes_quoted_scores_before_constructing_output():
    payload = {**threat(), "cylance_score": "-0.900"}
    assert (
        ListThreatsOutput(**normalize_numeric_score(payload)).model_dump()[
            "cylance_score"
        ]
        == -0.9
    )
    for invalid in ["NaN", "inf", "not-a-score", True, {}, None]:
        with pytest.raises(ActionFailure, match="numeric Cylance score"):
            normalize_numeric_score({**payload, "cylance_score": invalid})


def test_hunt_retains_null_policy_and_other_vendor_values():
    payload = hunt_result()
    payload["policy_id"] = None
    assert HuntFileOutput(**payload).policy_id is None
    payload["policy_id"] = {"variant": True}
    assert HuntFileOutput(**payload).model_dump() == payload
