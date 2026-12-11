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
from .pagination import paginate
from ._validators import validate_limit
from pydantic import NonNegativeInt, ConfigDict, field_validator
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client


class ListEndpointsParams(Params):
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class PolicyOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str | None = OutputField(
        example_values=["Default"], column_name="Policy Name"
    )
    id: str | None = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
        column_name="Policy ID",
    )


class ProductsOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(example_values=["protect"])
    status: str | None = OutputField(example_values=["Online"])
    version: str = OutputField(example_values=["2.0.1480"])


class ListEndpointsOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(example_values=["Test user name"], column_name="Name")
    ip_addresses: list[str] = OutputField(
        cef_types=["ip"], example_values=["10.16.0.34"], column_name="IP Address"
    )
    policy: PolicyOutput
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["7759ff47-3a1b-4b4a-80d9-3fde405faf7b"],
        column_name="Device ID",
    )
    agent_version: str = OutputField(example_values=["2.0.1480"])
    date_first_registered: str = OutputField(example_values=["2018-04-04T18:28:13"])
    date_offline: str | None = OutputField(example_values=[""])
    mac_addresses: list[str] = OutputField(example_values=["C8-2A-14-54-8A-20"])
    os_kernel_version: str = OutputField(example_values=["10.11.0"])
    products: list[ProductsOutput]
    state: str = OutputField(example_values=["Online"])


class ListEndpointsSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_endpoints: NonNegativeInt = OutputField()


def list_endpoints(
    params: ListEndpointsParams, soar: SOARClient, asset: Asset
) -> list[ListEndpointsOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(client, "/devices/v2", limit=params.limit)
        soar.set_summary(ListEndpointsSummary(num_endpoints=len(items)))
        return [ListEndpointsOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
