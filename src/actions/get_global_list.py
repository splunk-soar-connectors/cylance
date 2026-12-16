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
from ._validators import normalize_numeric_score, validate_limit
from pydantic import NonNegativeInt, ConfigDict, field_validator
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client


class GetGlobalListParams(Params):
    list_type_id: str = Param(
        description="List type of which the threat belongs to",
        value_list=["GlobalQuarantine", "GlobalSafe"],
    )
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class GetGlobalListOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    @field_validator("cylance_score", mode="before")
    @classmethod
    def normalize_score(cls, value):
        return normalize_numeric_score(value)

    name: str = OutputField(
        cef_types=["file name"],
        example_values=["711.rar|711/670d52a15668(Server).exe"],
        column_name="File Name",
    )
    cylance_score: float | None = OutputField(
        example_values=[-0.999], column_name="Cylance Score"
    )
    classification: str = OutputField(
        example_values=["Malware"], column_name="Classification"
    )
    sub_classification: str = OutputField(
        example_values=["Trojan"], column_name="Sub Classification"
    )
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "CC0CA86E194D2849C2B6C273C46A6A5D2B4846A72DE50033E8638724CAE07786"  # pragma: allowlist secret - inherited public hash example
        ],
        column_name="SHA256 Hash",
    )  # pragma: allowlist secret
    added: str = OutputField(example_values=["2018-04-11T04:05:18"])
    added_by: str = OutputField(example_values=["85015301-d17e-4b77-b459-707ff310cab2"])
    av_industry: float | None
    category: str
    list_type: str = OutputField(example_values=["GlobalQuarantine"])
    md5: str = OutputField(
        cef_types=["md5"],
        example_values=[
            "00BFEFEEEAC3CE8CA86F04B712FF5F05",  # pragma: allowlist secret - inherited public hash example
        ],
    )  # pragma: allowlist secret
    reason: str = OutputField(example_values=["Suspicious file"])


class GetGlobalListSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_items: NonNegativeInt = OutputField()


def get_global_list(
    params: GetGlobalListParams, soar: SOARClient, asset: Asset
) -> list[GetGlobalListOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(
                client,
                "/globallists/v2",
                limit=params.limit,
                params={
                    "listTypeId": {"GlobalQuarantine": 0, "GlobalSafe": 1}[
                        params.list_type_id
                    ]
                },
            )
        soar.set_summary(GetGlobalListSummary(num_items=len(items)))
        return [GetGlobalListOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
