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


class ListZonesParams(Params):
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class ListZonesOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField(
        cef_types=["cylance zone name"],
        example_values=["test-zone"],
        column_name="Name",
    )
    criticality: str = OutputField(example_values=["Normal"], column_name="Criticality")
    id: str = OutputField(
        cef_types=["cylance zone id"],
        example_values=["d7561d6b-3eff-459b-bde2-3a6eec15b228"],
        column_name="Zone ID",
    )
    policy_id: str | None = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
        column_name="Policy ID",
    )
    date_created: str = OutputField(example_values=["2018-04-06T20:40:25"])
    date_modified: str = OutputField(example_values=["2018-04-06T20:40:25"])
    update_type: str = OutputField(example_values=["Production"])
    zone_rule_id: str | None


class GetZonesSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_zones: NonNegativeInt = OutputField()


def get_zones(
    params: ListZonesParams, soar: SOARClient, asset: Asset
) -> list[ListZonesOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(client, "/zones/v2", limit=params.limit)
        soar.set_summary(GetZonesSummary(num_zones=len(items)))
        return [ListZonesOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
