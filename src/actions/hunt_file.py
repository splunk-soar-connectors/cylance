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
from soar_sdk.exceptions import ActionFailure
from ._validators import SHA256
from .pagination import paginate
from ._validators import validate_limit
from pydantic import NonNegativeInt, ConfigDict, field_validator
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client


class HuntFileParams(Params):
    hash: SHA256 = Param(
        description="SHA256 hash of the file to hunt",
        primary=True,
        cef_types=["sha256"],
    )
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class HuntFileOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(
        example_values=["localhost.localdomain"], column_name="Name"
    )
    ip_addresses: list[str] = OutputField(
        cef_types=["ip"], example_values=["172.16.95.133"], column_name="IP Address"
    )
    file_path: str = OutputField(
        example_values=["/home/2211.rar|2211/update/server.Dat"],
        column_name="File Path",
    )
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["f20c5afa-7614-46d3-bd54-d555e34b140b"],
        column_name="Device ID",
    )
    policy_id: str | None = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
        column_name="Policy ID",
    )
    agent_version: str = OutputField(example_values=["2.0.1480"])
    date_found: str = OutputField(example_values=["2018-04-06T20:54:14"])
    file_status: str = OutputField(example_values=["Default"])
    mac_addresses: list[str] = OutputField(
        cef_types=["mac address"], example_values=["00-0C-29-48-A0-45"]
    )
    state: str = OutputField(example_values=["OnLine"])


class HuntFileSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_items: NonNegativeInt = OutputField()


def hunt_file(
    params: HuntFileParams, soar: SOARClient, asset: Asset
) -> list[HuntFileOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(
                client, f"/threats/v2/{params.hash}/devices", limit=params.limit
            )
        soar.set_summary(HuntFileSummary(num_items=len(items)))
        return [HuntFileOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
