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
import httpx2
from soar_sdk.abstract import SOARClient
from soar_sdk.exceptions import ActionFailure

from .asset import Asset
from .auth import get_authenticated_cylance_client


def run_test_connectivity(soar: SOARClient, asset: Asset) -> None:
    # Explicit connectivity checks validate current credentials, not a cached token.
    asset.auth_state.pop("access_token", None)
    try:
        with get_authenticated_cylance_client(asset) as client:
            client.get("/users/v2")
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
