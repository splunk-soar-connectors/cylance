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
"""Cylance JWT exchange through native HTTPX2 authentication flow.

Use public SDK auth_state and StaticTokenAuth bearer injection. The vendor's
JSON JWT exchange is not the OAuth client-credentials grant. Legacy root token
cache is ignored; a missing public cache token is exchanged afresh.
"""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx2
import jwt
from soar_sdk.auth import StaticTokenAuth
from soar_sdk.exceptions import ActionFailure

from .asset import Asset
from .actions.response import validate_api_response


CYLANCE_REGION_CODES = {
    "Asia-Pacific - North": "-apne1",
    "Asia-Pacific - Southeast": "-au",
    "Europe - Central": "-euc1",
    "Government": ".us",
    "North America": "",
    "South America": "-sae1",
}


def load_cached_token(auth_state):
    token = auth_state.get("access_token")
    return token if isinstance(token, str) and token else None


class CylanceAuth(httpx2.Auth):
    """Yield token exchanges and at most one401retry through HTTPX's own flow."""

    def __init__(
        self, auth_state, application_id, application_secret, tenant_id, token_url
    ):
        self.auth_state = auth_state
        self.application_id = application_id
        self.application_secret = application_secret
        self.tenant_id = tenant_id
        self.token_url = token_url

    def sync_auth_flow(self, request):
        # Buffer request content before a possible retry (including POST/PUT).
        request.read()
        token = load_cached_token(self.auth_state)
        for _ in range(2):
            if token is None:
                response = yield self._token_request(request.extensions)
                response.read()
                token = self._save_token(response)
            # SDK bearer auth owns the Authorization header formatting.
            request = next(StaticTokenAuth(token).auth_flow(request))
            response = yield request
            if response.status_code != 401:
                return
            response.read()
            self.auth_state.pop("access_token", None)
            token = None
        raise ActionFailure("Cylance API request failed with HTTP status 401")

    def _token_request(self, extensions):
        now = datetime.now(UTC)
        claims = {
            "exp": int((now + timedelta(seconds=1800)).timestamp()),
            "iat": int(now.timestamp()),
            "iss": "http://cylance.com",
            "sub": self.application_id,
            "tid": self.tenant_id,
            "jti": str(uuid4()),
        }
        try:
            signed_token = jwt.encode(
                claims, self.application_secret, algorithm="HS256"
            )
        except (jwt.PyJWTError, TypeError, ValueError) as exc:
            raise ActionFailure("Could not generate an auth token") from exc
        return httpx2.Request(
            "POST",
            self.token_url,
            headers={"Accept": "application/json"},
            json={"auth_token": signed_token},
            extensions=extensions,
        )

    def _save_token(self, response):
        if not response.is_success:
            raise ActionFailure(
                f"Could not generate an access token: HTTP status {response.status_code}"
            )
        try:
            token = response.json()["access_token"]
        except (ValueError, KeyError, TypeError):
            raise ActionFailure(
                "Could not generate an access token: invalid JSON token response"
            ) from None
        if not isinstance(token, str) or not token:
            raise ActionFailure(
                "Could not generate an access token: empty token response"
            )
        self.auth_state["access_token"] = token
        return token


def get_authenticated_cylance_client(
    asset: Asset, *, timeout: int = 30
) -> httpx2.Client:
    base_url = (
        f"https://protectapi{CYLANCE_REGION_CODES[asset.region_code]}.cylance.com"
    )
    return httpx2.Client(
        base_url=base_url,
        auth=CylanceAuth(
            asset.auth_state,
            asset.application_id,
            asset.application_secret,
            asset.tenant_id,
            f"{base_url}/auth/v2/token",
        ),
        timeout=timeout,
        verify=True,
        follow_redirects=False,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        event_hooks={"response": [validate_api_response]},
    )
