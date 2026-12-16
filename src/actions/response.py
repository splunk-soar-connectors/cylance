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
"""Sanitized shared response policy; HTTP methods remain in their actions.

Status meanings and rate-limit guidance: Cylance User API Guide, pp21-22.
Empty mutation responses and the two global-list phrases preserve legacy
behavior; the guide does not specify 204 or a general error-envelope schema.
"""

import httpx2
from soar_sdk.exceptions import ActionFailure

_PAYLOAD_EXTENSION = "cylance.json_payload"

_STATUS_GUIDANCE = {
    400: "Check the request parameters and JSON payload",
    403: "Check the application's permissions for this operation",
    404: "Check that the requested resource exists and its identifier is correct",
    409: "The request conflicts with the current resource state",
    429: "Rate limit exceeded; wait 60 seconds before retrying",
    500: "Cylance encountered a server error; contact BlackBerry Support",
    501: "This operation is not implemented by Cylance",
}


class CylanceAPIError(ActionFailure):
    """A sanitized HTTP failure with status available to action-specific recovery."""

    def __init__(self, message, status_code):
        super().__init__(message)
        self.status_code = status_code


def _global_list_condition(response):
    """Recognize only fixed legacy messages in bounded structured JSON."""
    if response.request.url.path != "/globallists/v2":
        return None
    if response.status_code not in (400, 404, 409):
        return None
    phrase = {
        "POST": "There's already an entry for this threat",
        "DELETE": "There's no entry for this threat",
    }.get(response.request.method)
    if phrase is None or len(response.content) > 16384:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    if isinstance(payload, str):
        return phrase if payload.strip() == phrase else None
    if not isinstance(payload, dict | list):
        return None
    pending = [(payload, 0)]
    visited = 0
    while pending and visited < 64:
        value, depth = pending.pop()
        visited += 1
        if isinstance(value, str) and value.strip() == phrase:
            return phrase
        if depth < 4:
            children = (
                value.values()
                if isinstance(value, dict)
                else value
                if isinstance(value, list)
                else ()
            )
            for child in children:
                if len(pending) + visited >= 64:
                    break
                pending.append((child, depth + 1))
    return None


def _allows_empty_mutation(request):
    # Compatibility only: no claim that these endpoints document HTTP204.
    return (
        request.url.path == "/globallists/v2" and request.method in ("POST", "DELETE")
    ) or (
        request.method == "PUT"
        and request.url.path.startswith("/zones/v2/")
        and bool(request.url.path.removeprefix("/zones/v2/"))
    )


def get_api_payload(response: httpx2.Response) -> dict:
    """Return the resource object already decoded by the response hook."""
    return response.extensions[_PAYLOAD_EXTENSION]


def validate_api_response(response: httpx2.Response) -> None:
    """Reject status, malformed JSON, and missing consumed-object responses."""
    # Token responses and401 belong to native authentication's single retry.
    if response.request.url.path == "/auth/v2/token" or response.status_code == 401:
        return
    response.read()
    if not response.is_success:
        message = f"Cylance API request failed with HTTP status {response.status_code}"
        detail = _global_list_condition(response) or _STATUS_GUIDANCE.get(
            response.status_code
        )
        if detail:
            message += f": {detail}"
        raise CylanceAPIError(message, response.status_code)
    if not response.content:
        if _allows_empty_mutation(response.request) or (
            response.status_code == 200
            and response.request.method == "GET"
            and response.request.url.path == "/users/v2"
        ):
            response.extensions[_PAYLOAD_EXTENSION] = {}
            return
        raise ActionFailure("Cylance API returned an empty response")
    try:
        payload = response.json()
    except ValueError:
        raise ActionFailure("Cylance API returned an invalid JSON response") from None
    if not isinstance(payload, dict):
        raise ActionFailure("Cylance API returned an invalid JSON object response")
    response.extensions[_PAYLOAD_EXTENSION] = payload
