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
from soar_sdk.abstract import SOARClient
from soar_sdk.app import App
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.asset import BaseAsset, AssetField
from soar_sdk.logging import getLogger

logger = getLogger()


class Asset(BaseAsset):
    tenant_id: str = AssetField(description="Tenant unique identifier")
    application_id: str = AssetField(description="Application unique identifier")
    application_secret: str = AssetField(
        description="Application secret to sign the auth token with"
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


app = App(
    name="cylance",
    app_type="endpoint",
    logo="logo_cylance.svg",
    logo_dark="logo_cylance_dark.svg",
    product_vendor="Cylance",
    product_name="CylancePROTECT",
    publisher="Splunk",
    appid="e297b2aa-e103-4cc3-8cd9-14ee75d60308",
    fips_compliant=True,
    encrypt_cache_state=True,
    encrypt_ingest_state=True,
    asset_cls=Asset,
)


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    raise NotImplementedError()


class ListEndpointsParams(Params):
    limit: float | None = Param(description="Number of results to fetch")


class PolicyOutput(ActionOutput):
    id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
    )
    name: str = OutputField(example_values=["Default"])


class ProductsOutput(ActionOutput):
    name: str = OutputField(example_values=["protect"])
    status: str = OutputField(example_values=["Online"])
    version: str = OutputField(example_values=["2.0.1480"])


class ListEndpointsOutput(ActionOutput):
    agent_version: str = OutputField(example_values=["2.0.1480"])
    date_first_registered: str = OutputField(example_values=["2018-04-04T18:28:13"])
    date_offline: str = OutputField(example_values=[""])
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["7759ff47-3a1b-4b4a-80d9-3fde405faf7b"],
    )
    ip_addresses: str = OutputField(cef_types=["ip"], example_values=["10.16.0.34"])
    mac_addresses: str = OutputField(example_values=["C8-2A-14-54-8A-20"])
    name: str = OutputField(example_values=["Test user name"])
    os_kernel_version: str = OutputField(example_values=["10.11.0"])
    policy: PolicyOutput
    products: list[ProductsOutput]
    state: str = OutputField(example_values=["Online"])


@app.action(
    description="List all the endpoints/sensors configured on the device",
    action_type="investigate",
)
def list_endpoints(
    params: ListEndpointsParams, soar: SOARClient, asset: Asset
) -> ListEndpointsOutput:
    raise NotImplementedError()


class ListThreatsParams(Params):
    unique_device_id: str = Param(
        description="ID of the device to fetch threats",
        primary=True,
        cef_types=["cylance device id"],
    )
    limit: float | None = Param(description="Number of results to fetch")


class ListThreatsOutput(ActionOutput):
    classification: str = OutputField(example_values=["Malware"])
    cylance_score: float = OutputField(example_values=[-1])
    date_found: str = OutputField(example_values=["2018-04-06T20:54:14"])
    file_path: str = OutputField(
        cef_types=["file name"],
        example_values=["/home/2211.rar|2211/update/server.Dat"],
    )
    file_status: str = OutputField(example_values=["Default"])
    name: str = OutputField(
        cef_types=["file name"], example_values=["2211.rar|2211/update/server.Dat"]
    )
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "F5DCF6100E1CA85CFF034E7A45EEC468921E3D11463475B7F6AE06F39A17F044"
        ],
    )
    sub_classification: str = OutputField(example_values=["Trojan"])


@app.action(
    description="Get a list of threats on the specific device",
    action_type="investigate",
)
def get_threats(
    params: ListThreatsParams, soar: SOARClient, asset: Asset
) -> ListThreatsOutput:
    raise NotImplementedError()


class GetSystemInfoParams(Params):
    unique_device_id: str = Param(
        description="ID of the device to get info",
        primary=True,
        cef_types=["cylance device id"],
    )


class PolicyOutput(ActionOutput):
    id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["00000000-0000-0000-0000-000000000000"],
    )
    name: str = OutputField(example_values=["Default"])


class ProductsOutput(ActionOutput):
    name: str = OutputField(example_values=["protect"])
    status: str = OutputField(example_values=["Online"])
    version: str = OutputField(example_values=["2.0.1480"])


class GetSystemInfoOutput(ActionOutput):
    agent_version: str = OutputField(example_values=["2.0.1480"])
    background_detection: bool = OutputField(example_values=[True])
    date_first_registered: str = OutputField(example_values=["2018-04-04T18:28:13"])
    date_last_modified: str
    date_offline: str
    distinguished_name: str = OutputField(example_values=[""])
    host_name: str = OutputField(example_values=["Test-user"])
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["7759ff47-3a1b-4b4a-80d9-3fde405faf7b"],
    )
    ip_addresses: str = OutputField(cef_types=["ip"], example_values=["10.16.0.34"])
    is_safe: bool = OutputField(example_values=[True])
    last_logged_in_user: str = OutputField(example_values=["Test"])
    mac_addresses: str = OutputField(example_values=["C8-2A-14-54-8A-20"])
    name: str = OutputField(example_values=["Test user name"])
    os_kernel_version: str = OutputField(example_values=["10.11.0"])
    os_version: str = OutputField(example_values=["Mac OS X El Capitan 10.11.6"])
    policy: PolicyOutput
    products: list[ProductsOutput]
    state: str = OutputField(example_values=["Online"])
    update_available: bool = OutputField(example_values=[True])
    update_type: str


@app.action(description="Get information about an endpoint", action_type="investigate")
def get_system_info(
    params: GetSystemInfoParams, soar: SOARClient, asset: Asset
) -> GetSystemInfoOutput:
    raise NotImplementedError()


class HuntFileParams(Params):
    hash: str = Param(
        description="SHA256 hash of the file to hunt",
        primary=True,
        cef_types=["sha256"],
    )
    limit: float | None = Param(description="Number of results to fetch")


class HuntFileOutput(ActionOutput):
    agent_version: str = OutputField(example_values=["2.0.1480"])
    date_found: str = OutputField(example_values=["2018-04-06T20:54:14"])
    file_path: str = OutputField(
        example_values=["/home/2211.rar|2211/update/server.Dat"]
    )
    file_status: str = OutputField(example_values=["Default"])
    id: str = OutputField(
        cef_types=["cylance device id"],
        example_values=["f20c5afa-7614-46d3-bd54-d555e34b140b"],
    )
    ip_addresses: str = OutputField(cef_types=["ip"], example_values=["172.16.95.133"])
    mac_addresses: str = OutputField(
        cef_types=["mac address"], example_values=["00-0C-29-48-A0-45"]
    )
    name: str = OutputField(example_values=["localhost.localdomain"])
    policy_id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
    )
    state: str = OutputField(example_values=["OnLine"])


@app.action(
    description="Hunt a file on the network using the hash", action_type="investigate"
)
def hunt_file(params: HuntFileParams, soar: SOARClient, asset: Asset) -> HuntFileOutput:
    raise NotImplementedError()


class GetGlobalListParams(Params):
    list_type_id: str = Param(
        description="List type of which the threat belongs to",
        value_list=["GlobalQuarantine", "GlobalSafe"],
    )
    limit: float | None = Param(description="Number of results to fetch")


class GetGlobalListOutput(ActionOutput):
    added: str = OutputField(example_values=["2018-04-11T04:05:18"])
    added_by: str = OutputField(example_values=["85015301-d17e-4b77-b459-707ff310cab2"])
    av_industry: str
    category: str
    classification: str = OutputField(example_values=["Malware"])
    cylance_score: float = OutputField(example_values=[-0.999])
    list_type: str = OutputField(example_values=["GlobalQuarantine"])
    md5: str = OutputField(
        cef_types=["md5"], example_values=["00BFEFEEEAC3CE8CA86F04B712FF5F05"]
    )
    name: str = OutputField(
        cef_types=["file name"], example_values=["711.rar|711/670d52a15668(Server).exe"]
    )
    reason: str = OutputField(example_values=["Suspicious file"])
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "CC0CA86E194D2849C2B6C273C46A6A5D2B4846A72DE50033E8638724CAE07786"
        ],
    )
    sub_classification: str = OutputField(example_values=["Trojan"])


@app.action(
    description="Retrieve the hashes for the given type of list",
    action_type="investigate",
)
def get_global_list(
    params: GetGlobalListParams, soar: SOARClient, asset: Asset
) -> GetGlobalListOutput:
    raise NotImplementedError()


class UnblockHashParams(Params):
    hash: str = Param(
        description="SHA256 hash for the threat", primary=True, cef_types=["sha256"]
    )
    list_type: str = Param(
        description="List type to which the threat belongs",
        value_list=["GlobalQuarantine", "GlobalSafe"],
    )


@app.action(description="Unblock a file hash", action_type="correct", read_only=False)
def unblock_hash(
    params: UnblockHashParams, soar: SOARClient, asset: Asset
) -> ActionOutput:
    raise NotImplementedError()


class BlockHashParams(Params):
    hash: str = Param(
        description="SHA256 hash for the threat", primary=True, cef_types=["sha256"]
    )
    reason: str = Param(description="Reason why the file was added to the list")
    list_type: str = Param(
        description="List type to which the threat belongs",
        value_list=["GlobalQuarantine", "GlobalSafe"],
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
    )


@app.action(
    description="Block a file hash",
    action_type="contain",
    read_only=False,
    verbose="Action parameter 'category' is required only if the list_type value is GlobalSafe.",
)
def block_hash(params: BlockHashParams, soar: SOARClient, asset: Asset) -> ActionOutput:
    raise NotImplementedError()


class GetFileParams(Params):
    hash: str = Param(
        description="SHA256 hash of file to download",
        primary=True,
        cef_types=["sha256"],
    )


@app.action(description="Download a file to the vault", action_type="investigate")
def get_file(params: GetFileParams, soar: SOARClient, asset: Asset) -> ActionOutput:
    raise NotImplementedError()


class GetFileInfoParams(Params):
    hash: str = Param(
        description="SHA256 hash of file", primary=True, cef_types=["sha256"]
    )


class GetFileInfoOutput(ActionOutput):
    auto_run: bool
    av_industry: str
    cert_issuer: str
    cert_publisher: str
    cert_timestamp: str = OutputField(example_values=["0001-01-01T00:00:00"])
    classification: str = OutputField(example_values=["Malware"])
    cylance_score: float = OutputField(example_values=[-1])
    detected_by: str = OutputField(example_values=["File Watcher"])
    file_size: float = OutputField(example_values=[135301])
    global_quarantined: bool = OutputField(example_values=[True])
    md5: str = OutputField(
        cef_types=["md5"], example_values=["9ECA5D103CD63622B620A93B40C93A78"]
    )
    name: str = OutputField(example_values=["2211.rar|2211/update/server.Dat"])
    running: bool = OutputField(example_values=[True])
    safelisted: bool = OutputField(example_values=[True])
    sha256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "F5DCF6100E1CA85CFF034E7A45EEC468921E3D11463475B7F6AE06F39A17F044"
        ],
    )
    signed: bool
    sub_classification: str = OutputField(example_values=["Trojan"])
    unique_to_cylance: bool


@app.action(description="Get information about a file", action_type="investigate")
def get_file_info(
    params: GetFileInfoParams, soar: SOARClient, asset: Asset
) -> GetFileInfoOutput:
    raise NotImplementedError()


class UpdateZoneParams(Params):
    unique_zone_id: str = Param(
        description="Zone ID to update info of",
        primary=True,
        cef_types=["cylance zone id"],
    )
    name: str = Param(
        description="Name of the zone to be updated",
        primary=True,
        cef_types=["cylance zone name"],
    )
    policy_id: str = Param(
        description="Unique ID of the policy to be assigned to the zone",
        primary=True,
        cef_types=["cylance policy id"],
    )
    criticality: str = Param(
        description="Criticality of the zone to be updated",
        value_list=["Low", "Normal", "High"],
    )


@app.action(
    description="Update the details of a zone", action_type="generic", read_only=False
)
def update_zone(
    params: UpdateZoneParams, soar: SOARClient, asset: Asset
) -> ActionOutput:
    raise NotImplementedError()


class ListPoliciesParams(Params):
    limit: float | None = Param(description="Number of results to fetch")


class ListPoliciesOutput(ActionOutput):
    date_added: str = OutputField(example_values=["2018-04-11T04:43:56.967"])
    date_modified: str = OutputField(example_values=["2018-04-11T04:43:56.967"])
    device_count: float = OutputField(example_values=[0])
    id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["9eff3f0c-069d-43c1-8dae-7ee9b7cdbc7d"],
    )
    name: str = OutputField(example_values=["admin's policy"])
    zone_count: float = OutputField(example_values=[0])


@app.action(description="Get a list of tenant policies", action_type="investigate")
def get_policies(
    params: ListPoliciesParams, soar: SOARClient, asset: Asset
) -> ListPoliciesOutput:
    raise NotImplementedError()


class ListZonesParams(Params):
    limit: float | None = Param(description="Number of results to fetch")


class ListZonesOutput(ActionOutput):
    criticality: str = OutputField(example_values=["Normal"])
    date_created: str = OutputField(example_values=["2018-04-06T20:40:25"])
    date_modified: str = OutputField(example_values=["2018-04-06T20:40:25"])
    id: str = OutputField(
        cef_types=["cylance zone id"],
        example_values=["d7561d6b-3eff-459b-bde2-3a6eec15b228"],
    )
    name: str = OutputField(
        cef_types=["cylance zone name"], example_values=["test-zone"]
    )
    policy_id: str = OutputField(
        cef_types=["cylance policy id"],
        example_values=["73dee1b4-98d2-4728-8ad7-3b374c688c69"],
    )
    update_type: str = OutputField(example_values=["Production"])
    zone_rule_id: str


@app.action(description="Get a list of tenant zones", action_type="investigate")
def get_zones(
    params: ListZonesParams, soar: SOARClient, asset: Asset
) -> ListZonesOutput:
    raise NotImplementedError()


if __name__ == "__main__":
    app.cli()
