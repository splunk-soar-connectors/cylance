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
from pydantic import ConfigDict, ValidationError
from soar_sdk.action_results import ActionOutput, OutputField, ActionResult
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.exceptions import ActionFailure
from .response import get_api_payload
from ..asset import Asset
import httpx2
from ..auth import get_authenticated_cylance_client
from ._validators import normalize_uuid


class UpdateZoneParams(Params):
    unique_zone_id: str = Param(
        description="Zone ID to update info of",
        primary=True,
        cef_types=["cylance zone id"],
        column_name="Zone ID",
    )
    name: str = Param(
        description="Name of the zone to be updated",
        primary=True,
        cef_types=["cylance zone name"],
        column_name="Zone Name",
    )
    policy_id: str = Param(
        description="Unique ID of the policy to be assigned to the zone",
        primary=True,
        cef_types=["cylance policy id"],
    )
    criticality: str = Param(
        description="Criticality of the zone to be updated",
        value_list=["Low", "Normal", "High"],
        column_name="Updated Criticality",
    )


class UpdateZoneOutput(ActionOutput):
    """Documented zone fields, optional because empty legacy successes are accepted."""

    model_config = ConfigDict(
        extra="allow", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str | None = OutputField()
    policy_id: str | None = OutputField(cef_types=["cylance policy id"])
    criticality: str | None = OutputField()


def update_zone(params: UpdateZoneParams, soar: SOARClient, asset: Asset):
    try:
        try:
            zone = normalize_uuid(params.unique_zone_id)
        except (AttributeError, TypeError, ValueError) as exc:
            raise ActionFailure("Invalid unique_zone_id: expected a UUID") from exc
        with get_authenticated_cylance_client(asset) as client:
            http_response = client.put(
                f"/zones/v2/{zone}",
                json={
                    "name": params.name,
                    "policy_id": params.policy_id,
                    "criticality": params.criticality,
                },
            )
            response = get_api_payload(http_response)
        message = "Successfully updated zone"
        try:
            output = UpdateZoneOutput(**response)
        except ValidationError as exc:
            # Validation errors identify the top-level fields to omit. Keep
            # successful fields and extra vendor metadata in the result.
            invalid_fields = {error["loc"][0] for error in exc.errors()}
            response = {
                key: value
                for key, value in response.items()
                if key not in invalid_fields
            }
            message += "; invalid response metadata was omitted"
            if not response:
                return ActionResult(True, message, param=params.model_dump())
            output = UpdateZoneOutput(**response)
        result = ActionResult(True, message, param=params.model_dump())
        result.add_data(output.model_dump(include=set(response)))
        return result
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
