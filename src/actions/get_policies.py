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


class ListPoliciesParams(Params):
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class ListPoliciesOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    zone_count: NonNegativeInt = OutputField(
        example_values=[0], column_name="Zone Count"
    )
    name: str = OutputField(
        example_values=["admin's policy"], column_name="Policy Name"
    )
    device_count: NonNegativeInt = OutputField(
        example_values=[0], column_name="Device Count"
    )
    id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["9eff3f0c-069d-43c1-8dae-7ee9b7cdbc7d"],
        column_name="Policy ID",
    )
    date_added: str = OutputField(example_values=["2018-04-11T04:43:56.967"])
    date_modified: str = OutputField(example_values=["2018-04-11T04:43:56.967"])


class GetPoliciesSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_policies: NonNegativeInt = OutputField()


def get_policies(
    params: ListPoliciesParams, soar: SOARClient, asset: Asset
) -> list[ListPoliciesOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(client, "/policies/v2", limit=params.limit)
        soar.set_summary(GetPoliciesSummary(num_policies=len(items)))
        return [ListPoliciesOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
