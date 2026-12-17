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
from pydantic import NonNegativeInt
from soar_sdk.exceptions import ActionFailure
from .response import get_api_payload
from ._validators import validate_action_hash
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField, PermissiveActionOutput
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client


class GetFileInfoParams(Params):
    hash: str = Param(
        description="SHA256 hash of file", primary=True, cef_types=["sha256"]
    )


class GetFileInfoOutput(PermissiveActionOutput):
    cylance_score: float = OutputField(example_values=[-1], column_name="Cylance Score")
    global_quarantined: bool = OutputField(
        example_values=[True], column_name="Global Quarantined"
    )
    name: str = OutputField(
        example_values=["2211.rar|2211/update/server.Dat"], column_name="Name"
    )
    sub_classification: str = OutputField(
        example_values=["Trojan"], column_name="Sub Classification"
    )
    auto_run: bool
    av_industry: float | None
    cert_issuer: str
    cert_publisher: str
    cert_timestamp: str = OutputField(example_values=["0001-01-01T00:00:00"])
    classification: str = OutputField(example_values=["Malware"])
    detected_by: str = OutputField(example_values=["File Watcher"])
    file_size: NonNegativeInt = OutputField(example_values=[135301])
    md5: str = OutputField(
        cef_types=["md5"],
        example_values=[
            "9ECA5D103CD63622B620A93B40C93A78",  # pragma: allowlist secret - inherited public hash example
        ],
    )  # pragma: allowlist secret
    running: bool = OutputField(example_values=[True])
    safelisted: bool = OutputField(example_values=[True])
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "F5DCF6100E1CA85CFF034E7A45EEC468921E3D11463475B7F6AE06F39A17F044"  # pragma: allowlist secret - inherited public hash example
        ],
    )  # pragma: allowlist secret
    signed: bool
    unique_to_cylance: bool


class GetFileInfoSummary(ActionOutput):
    classification: str = OutputField(column_name="Classification")


def normalize_quarantine_spelling(response):
    if "global_quarantine" in response:
        flag = response["global_quarantine"]
        if response.get("global_quarantined", flag) is not flag:
            raise ActionFailure("Conflicting global quarantine flags")
        response = {**response, "global_quarantined": flag}
    if not isinstance(response.get("global_quarantined"), bool):
        raise ActionFailure("Invalid global quarantine flag")
    return response


def get_file_info(
    params: GetFileInfoParams, soar: SOARClient, asset: Asset
) -> GetFileInfoOutput:
    file_hash = validate_action_hash(params.hash)
    try:
        with get_authenticated_cylance_client(asset) as client:
            http_response = client.get(f"/threats/v2/{file_hash}")
            response = get_api_payload(http_response)
        response = normalize_quarantine_spelling(response)
        classification = response.get("classification")
        if not isinstance(classification, str):
            raise ActionFailure("Cylance API returned an invalid classification")
        soar.set_summary(GetFileInfoSummary(classification=classification))
        return GetFileInfoOutput(**response)
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
