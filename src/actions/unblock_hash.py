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
from soar_sdk.action_results import ActionOutput
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.exceptions import ActionFailure
from ._validators import SHA256
from ..asset import Asset
from .pagination import paginate
from .response import CylanceAPIError
import httpx2
from ..auth import get_authenticated_cylance_client


class UnblockHashParams(Params):
    hash: SHA256 = Param(
        description="SHA256 hash for the threat",
        primary=True,
        cef_types=["sha256"],
        column_name="SHA256 Hash",
    )
    list_type: str = Param(
        description="List type to which the threat belongs",
        value_list=["GlobalQuarantine", "GlobalSafe"],
        column_name="Hash's Previous List",
    )


class UnblockHashOutput(ActionOutput):
    """No response fields are specified by the global-list mutation API."""

    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )


def unblock_hash(
    params: UnblockHashParams, soar: SOARClient, asset: Asset
) -> list[UnblockHashOutput]:
    list_type_id = {"GlobalQuarantine": 0, "GlobalSafe": 1}.get(params.list_type)
    if list_type_id is None:
        raise ActionFailure(
            "Invalid list_type: expected GlobalQuarantine or GlobalSafe"
        )
    try:
        with get_authenticated_cylance_client(asset) as client:
            try:
                http_response = client.request(
                    "DELETE",
                    "/globallists/v2",
                    json={"sha256": params.hash, "list_type": params.list_type},
                )
                response = http_response.json() if http_response.content else {}
            except ActionFailure as exc:
                if "There's no entry for this threat" in str(exc):
                    soar.set_message("Hash is already unblocked")
                    return []
                if isinstance(exc, CylanceAPIError) and exc.status_code == 404:
                    try:
                        items = paginate(
                            client,
                            "/globallists/v2",
                            params={"listTypeId": list_type_id},
                            require_complete=True,
                        )
                    except ActionFailure as verify_error:
                        raise ActionFailure(
                            "Unable to verify the hash's current global list"
                        ) from verify_error
                    if any(
                        str(item.get("sha256", "")).lower() == params.hash.lower()
                        for item in items
                    ):
                        raise
                else:
                    raise
                soar.set_message("Hash is already unblocked")
                return []
        soar.set_message("Successfully unblocked hash")
        return [UnblockHashOutput(**response)]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
