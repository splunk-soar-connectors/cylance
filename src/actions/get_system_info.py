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
from pydantic import ConfigDict
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from .response import get_api_payload
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client
from ._validators import normalize_uuid


class GetSystemInfoParams(Params):
    unique_device_id: str = Param(
        description="ID of the device to get info",
        primary=True,
        cef_types=["cylance device id"],
    )


class PolicyOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    id: str | None = OutputField(
        cef_types=["cylance policy id"],
        example_values=["00000000-0000-0000-0000-000000000000"],
    )
    name: str | None = OutputField(example_values=["Default"])


class ProductsOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(example_values=["protect"])
    status: str | None = OutputField(example_values=["Online"])
    version: str = OutputField(example_values=["2.0.1480"])


class GetSystemInfoOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(example_values=["Test user name"], column_name="Name")
    state: str = OutputField(example_values=["Online"], column_name="State")
    os_version: str = OutputField(
        example_values=["Mac OS X El Capitan 10.11.6"], column_name="OS Version"
    )
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["7759ff47-3a1b-4b4a-80d9-3fde405faf7b"],
        column_name="Device ID",
    )
    agent_version: str = OutputField(example_values=["2.0.1480"])
    background_detection: bool = OutputField(example_values=[True])
    date_first_registered: str = OutputField(example_values=["2018-04-04T18:28:13"])
    date_last_modified: str | None
    date_offline: str | None
    distinguished_name: str = OutputField(example_values=[""])
    host_name: str = OutputField(example_values=["Test-user"])
    ip_addresses: list[str] = OutputField(
        cef_types=["ip"], example_values=["10.16.0.34"]
    )
    is_safe: bool = OutputField(example_values=[True])
    last_logged_in_user: str | None = OutputField(example_values=["Test"])
    mac_addresses: list[str] = OutputField(example_values=["C8-2A-14-54-8A-20"])
    os_kernel_version: str = OutputField(example_values=["10.11.0"])
    policy: PolicyOutput
    products: list[ProductsOutput]
    update_available: bool = OutputField(example_values=[True])
    update_type: str | None


class GetSystemInfoSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    id: str = OutputField(cef_types=["cylance device id"])
    is_safe: bool = OutputField()


def get_system_info(
    params: GetSystemInfoParams, soar: SOARClient, asset: Asset
) -> GetSystemInfoOutput:
    try:
        try:
            device = normalize_uuid(params.unique_device_id)
        except (AttributeError, TypeError, ValueError) as exc:
            raise ActionFailure("Invalid unique_device_id: expected a UUID") from exc
        with get_authenticated_cylance_client(asset) as client:
            http_response = client.get(f"/devices/v2/{device}")
            response = get_api_payload(http_response)
        soar.set_summary(
            GetSystemInfoSummary(id=response["id"], is_safe=response["is_safe"])
        )
        return GetSystemInfoOutput(**response)
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
