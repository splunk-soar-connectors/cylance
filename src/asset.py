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
from soar_sdk.asset import BaseAsset, AssetField


class Asset(BaseAsset):
    tenant_id: str = AssetField(description="Tenant unique identifier")
    application_id: str = AssetField(description="Application unique identifier")
    application_secret: str = AssetField(
        description="Application secret to sign the auth token with", sensitive=True
    )
    region_code: str = AssetField(
        description="Location where your organization's servers belong",
        value_list=[
            "Asia-Pacific - North",
            "Asia-Pacific - Southeast",
            "Europe - Central",
            "Government",
            "North America",
            "South America",
        ],
    )
