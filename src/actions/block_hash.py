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
from .pagination import paginate
from .response import CylanceAPIError
from pydantic import ConfigDict, field_validator
from soar_sdk.action_results import ActionOutput
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.exceptions import ActionFailure
from ._validators import SHA256
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client


class BlockHashParams(Params):
    hash: SHA256 = Param(
        description="SHA256 hash for the threat",
        primary=True,
        cef_types=["sha256"],
        column_name="SHA256 Hash",
    )
    reason: str = Param(
        description="Reason why the file was added to the list", column_name="Reason"
    )
    list_type: str = Param(
        description="List type to which the threat belongs",
        value_list=["GlobalQuarantine", "GlobalSafe"],
        column_name="List Type",
    )
    category: str | None = Param(
        description="Category for GlobalSafe list type",
        default="None",
        value_list=[
            "Admin Tool",
            "Commerical Software",
            "Drivers",
            "Internal Application",
            "Operating System",
            "Security Software",
            "None",
        ],
        column_name="Category",
    )

    @field_validator("category", mode="before")
    @classmethod
    def normalize_category_default(cls, value):
        return "None" if value is None else value


class BlockHashOutput(ActionOutput):
    """No response fields are specified by the global-list mutation API."""

    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )


def block_hash(
    params: BlockHashParams, soar: SOARClient, asset: Asset
) -> list[BlockHashOutput]:
    if params.list_type == "GlobalSafe" and params.category not in {
        "Admin Tool",
        "Commerical Software",
        "Commercial Software",
        "Drivers",
        "Internal Application",
        "Operating System",
        "Security Software",
        "None",
        "AdminTool",
        "CommercialSoftware",
        "InternalApplication",
        "OperatingSystem",
        "SecuritySoftware",
    }:
        raise ActionFailure("Invalid category for the Cylance global list")
    if params.list_type not in {"GlobalQuarantine", "GlobalSafe"}:
        raise ActionFailure(
            "Invalid list_type: expected GlobalQuarantine or GlobalSafe"
        )
    try:
        with get_authenticated_cylance_client(asset) as client:
            try:
                http_response = client.post(
                    "/globallists/v2",
                    json={
                        "sha256": params.hash,
                        "list_type": params.list_type,
                        "reason": params.reason,
                        "category": {
                            "Admin Tool": "AdminTool",
                            "Commerical Software": "CommercialSoftware",
                            "Commercial Software": "CommercialSoftware",
                            "Internal Application": "InternalApplication",
                            "Operating System": "OperatingSystem",
                            "Security Software": "SecuritySoftware",
                        }.get(params.category, params.category),
                    },
                )
                response = http_response.json() if http_response.content else {}
            except ActionFailure as exc:
                if not (
                    isinstance(exc, CylanceAPIError) and exc.status_code == 409
                ) and "There's already an entry for this threat" not in str(exc):
                    raise
                for list_type in (
                    params.list_type,
                    "GlobalSafe"
                    if params.list_type == "GlobalQuarantine"
                    else "GlobalQuarantine",
                ):
                    try:
                        items = paginate(
                            client,
                            "/globallists/v2",
                            params={
                                "listTypeId": {"GlobalQuarantine": 0, "GlobalSafe": 1}[
                                    list_type
                                ]
                            },
                        )
                    except ActionFailure as verify_error:
                        raise ActionFailure(
                            "Unable to verify the hash's current global list"
                        ) from verify_error
                    if any(
                        str(item.get("sha256", "")).lower() == params.hash.lower()
                        for item in items
                    ):
                        if list_type != params.list_type:
                            raise ActionFailure(
                                f"Hash is on the {list_type} list, not the requested {params.list_type} list"
                            ) from exc
                        soar.set_message(f"Hash is already on the {list_type} list")
                        return []
                if isinstance(exc, CylanceAPIError) and exc.status_code == 409:
                    raise
                raise ActionFailure(
                    "Hash was not found on either Cylance global list"
                ) from exc
        soar.set_message("Successfully blocked hash")
        return [BlockHashOutput(**response)]
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
