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
import math
from .pagination import paginate
from ._validators import validate_limit
from pydantic import NonNegativeInt, ConfigDict, field_validator
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client
from ._validators import normalize_uuid


class ListThreatsParams(Params):
    unique_device_id: str = Param(
        description="ID of the device to fetch threats",
        primary=True,
        cef_types=["cylance device id"],
    )
    limit: int | None = Param(
        description="Number of results to fetch; positive integer. Unbounded requests stop at 10,000 items.",
        default=None,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def normalize_limit(cls, value):
        return validate_limit(value)


class ListThreatsOutput(ActionOutput):
    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    @field_validator("cylance_score", mode="before")
    @classmethod
    def normalize_numeric_score(cls, value):
        if isinstance(value, str):
            try:
                value = float(value)
            except ValueError:
                raise ValueError("Invalid numeric Cylance score") from None
            if not math.isfinite(value):
                raise ValueError("Invalid numeric Cylance score")
        return value

    name: str = OutputField(
        cef_types=["file name"],
        example_values=["2211.rar|2211/update/server.Dat"],
        column_name="File Name",
    )
    cylance_score: float = OutputField(example_values=[-1], column_name="Cylance Score")
    classification: str = OutputField(
        example_values=["Malware"], column_name="Classification"
    )
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "F5DCF6100E1CA85CFF034E7A45EEC468921E3D11463475B7F6AE06F39A17F044"  # pragma: allowlist secret - inherited public hash example
        ],
        column_name="SHA256 Hash",
    )  # pragma: allowlist secret
    date_found: str = OutputField(example_values=["2018-04-06T20:54:14"])
    file_path: str = OutputField(
        cef_types=["file name"],
        example_values=["/home/2211.rar|2211/update/server.Dat"],
    )
    file_status: str = OutputField(example_values=["Default"])
    sub_classification: str = OutputField(example_values=["Trojan"])


class GetThreatsSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    num_threats: NonNegativeInt = OutputField()


def get_threats(
    params: ListThreatsParams, soar: SOARClient, asset: Asset
) -> list[ListThreatsOutput]:
    try:
        try:
            device = normalize_uuid(params.unique_device_id)
        except (AttributeError, TypeError, ValueError) as exc:
            raise ActionFailure("Invalid unique_device_id: expected a UUID") from exc
        with get_authenticated_cylance_client(asset) as client:
            items = paginate(
                client, f"/devices/v2/{device}/threats", limit=params.limit
            )
        soar.set_summary(GetThreatsSummary(num_threats=len(items)))
        return [ListThreatsOutput(**item) for item in items]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
