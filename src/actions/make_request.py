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
"""The SDK's native generic action, restricted to the configured Cylance API."""

import json
import math
from urllib.parse import parse_qsl, urlsplit

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from ..asset import Asset
from ..auth import get_authenticated_cylance_client


def _json_object(value, field):
    try:
        result = json.loads(value)
    except (TypeError, ValueError):
        raise ActionFailure(f"Invalid {field}: expected a JSON object") from None
    if not isinstance(result, dict):
        raise ActionFailure(f"Invalid {field}: expected a JSON object")
    return result


def _request_headers(value):
    headers = _json_object(value, "headers") if value else {}
    for key, item in headers.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ActionFailure("Invalid headers: names and values must be strings")
        if key.lower() in {"authorization", "proxy-authorization", "host"}:
            raise ActionFailure(
                "Invalid headers: authentication and Host are managed by the connector"
            )
        if not key or any(ord(char) < 32 or ord(char) == 127 for char in key + item):
            raise ActionFailure("Invalid headers: control characters are not allowed")
    return headers


def _request_query(value):
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except ValueError:
        return parse_qsl(value.removeprefix("?"), keep_blank_values=True)
    if not isinstance(parsed, dict):
        raise ActionFailure(
            "Invalid query_parameters: expected a JSON object or query string"
        )
    for item in parsed.values():
        values = item if isinstance(item, list) else [item]
        if any(isinstance(element, dict | list) for element in values):
            raise ActionFailure(
                "Invalid query_parameters: nested objects are not supported"
            )
    return parsed


def _validate_endpoint(endpoint):
    if (
        not endpoint.startswith("/")
        or endpoint.startswith("//")
        or "\\" in endpoint
        or "#" in endpoint
        or any(ord(char) <= 32 or ord(char) == 127 for char in endpoint)
    ):
        raise ActionFailure(
            "Invalid endpoint: use a relative API path beginning with a single slash"
        )
    try:
        parts = urlsplit(endpoint)
    except ValueError:
        raise ActionFailure("Invalid endpoint: expected a relative API path") from None
    if parts.scheme or parts.netloc:
        raise ActionFailure("Invalid endpoint: external URLs are not allowed")


def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Return resource HTTP statuses and response text without resource parsing."""
    method = params.http_method.upper()
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
        raise ActionFailure("Invalid http_method")
    _validate_endpoint(params.endpoint)
    if params.verify_ssl is False:
        raise ActionFailure(
            "Certificate verification cannot be disabled for Cylance requests"
        )
    timeout = 30 if params.timeout is None else params.timeout
    try:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int | float)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ActionFailure(
            "Invalid timeout: expected a positive finite number of seconds"
        ) from None
    headers = _request_headers(params.headers)
    query = _request_query(params.query_parameters)
    endpoint = urlsplit(params.endpoint)
    if query is not None:
        inline = parse_qsl(endpoint.query, keep_blank_values=True)
        query = list(httpx2.QueryParams(query).multi_items())
        query = inline + query
        request_endpoint = endpoint.path
    else:
        request_endpoint = params.endpoint
    body = _json_object(params.body, "body") if params.body else None
    try:
        with get_authenticated_cylance_client(asset, timeout=timeout) as client:
            # This action returns HTTP bodies as text, including non-JSON and
            # resource failures. Authentication still owns token exchange/401.
            client.event_hooks["response"] = []
            request = client.build_request(
                method,
                request_endpoint,
                headers=headers,
                params=query,
                json=body,
                content=b"" if params.body == "" else None,
            )
            if (request.url.scheme, request.url.host, request.url.port) != (
                client.base_url.scheme,
                client.base_url.host,
                client.base_url.port,
            ):
                raise ActionFailure("Invalid endpoint: external URLs are not allowed")
            response = client.send(request, follow_redirects=False)
            return MakeRequestOutput(
                status_code=response.status_code, response_body=response.text
            )
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
    except (httpx2.InvalidURL, TypeError, ValueError, OverflowError):
        raise ActionFailure("Invalid request parameters") from None
