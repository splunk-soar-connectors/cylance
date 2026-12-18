import logging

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
from soar_sdk.meta.actions import ActionMeta
from .asset import Asset
from .test_connectivity import run_test_connectivity

from .actions.make_request import make_request

from .actions.list_endpoints import list_endpoints, ListEndpointsSummary
from .actions.get_threats import get_threats, GetThreatsSummary
from .actions.get_system_info import get_system_info, GetSystemInfoSummary
from .actions.hunt_file import hunt_file, HuntFileSummary
from .actions.get_global_list import get_global_list, GetGlobalListSummary
from .actions.unblock_hash import unblock_hash
from .actions.block_hash import block_hash
from .actions.get_file import get_file, GetFileSummary
from .actions.get_file_info import get_file_info, GetFileInfoSummary
from .actions.update_zone import update_zone, UpdateZoneOutput
from .actions.get_policies import get_policies, GetPoliciesSummary
from .actions.get_zones import get_zones, GetZonesSummary


class _IPTableActionMeta(ActionMeta):
    """Use the array itself for native table cells; retain leaf datapaths."""

    def model_dump(self, *args, **kwargs):
        data = super().model_dump(*args, **kwargs)
        leaf_path = "action_result.data.*.ip_addresses.*"
        matches = [field for field in data["output"] if field["data_path"] == leaf_path]
        if len(matches) != 1 or "column_name" not in matches[0]:
            raise ValueError("Expected one IP address column in SDK metadata")
        leaf = matches[0]
        # SDK 8.0.2 puts array columns on the leaf wildcard. SOAR resolves
        # that table cell to null; the parent path retains the complete list.
        column = {
            "data_path": leaf_path.removesuffix(".*"),
            "data_type": "string",
            "column_name": leaf.pop("column_name"),
            "column_order": leaf.pop("column_order"),
        }
        data["output"].insert(data["output"].index(leaf) + 1, column)
        return data


def register_actions(app: App) -> App:
    app.make_request()(make_request)
    app.register_action(
        action=list_endpoints,
        name="list endpoints",
        identifier="list_endpoints",
        description="List all the endpoints/sensors configured on the device",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=ListEndpointsSummary,
    )
    app.register_action(
        action=get_threats,
        name="list threats",
        identifier="get_threats",
        description="Get a list of threats on the specific device",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetThreatsSummary,
    )
    app.register_action(
        action=get_system_info,
        name="get system info",
        identifier="get_system_info",
        description="Get information about an endpoint",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetSystemInfoSummary,
    )
    app.register_action(
        action=hunt_file,
        name="hunt file",
        identifier="hunt_file",
        description="Hunt a file on the network using the hash",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=HuntFileSummary,
    )
    app.register_action(
        action=get_global_list,
        name="get global list",
        identifier="get_global_list",
        description="Retrieve the hashes for the given type of list",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetGlobalListSummary,
    )
    app.register_action(
        action=unblock_hash,
        name="unblock hash",
        identifier="unblock_hash",
        description="Unblock a file hash",
        action_type="correct",
        read_only=False,
        render_as="table",
    )
    app.register_action(
        action=block_hash,
        name="block hash",
        identifier="block_hash",
        description="Block a file hash",
        action_type="contain",
        read_only=False,
        render_as="table",
    )
    app.register_action(
        action=get_file,
        name="get file",
        identifier="get_file",
        description="Download a file to the vault",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetFileSummary,
    )
    app.register_action(
        action=get_file_info,
        name="get file info",
        identifier="get_file_info",
        description="Get information about a file",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetFileInfoSummary,
    )
    app.register_action(
        action=update_zone,
        output_class=UpdateZoneOutput,
        name="update zone",
        identifier="update_zone",
        description="Update the details of a zone",
        action_type="generic",
        read_only=False,
        render_as="table",
    )
    app.register_action(
        action=get_policies,
        name="list policies",
        identifier="get_policies",
        description="Get a list of tenant policies",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetPoliciesSummary,
    )
    app.register_action(
        action=get_zones,
        name="list zones",
        identifier="get_zones",
        description="Get a list of tenant zones",
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=GetZonesSummary,
    )
    for identifier in ("list_endpoints", "hunt_file"):
        action = app.get_actions()[identifier]
        action.meta = _IPTableActionMeta(**dict(action.meta))
    return app


def create_cylance_app() -> App:
    # HTTPX INFO includes complete signed download URLs; HTTP core DEBUG can
    # include authorization headers. Keep transport diagnostics at WARNING.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    logging.getLogger("httpcore2").setLevel(logging.WARNING)
    app = App(
        name="CylancePROTECT",
        app_type="endpoint",
        logo="logo_cylance.svg",
        logo_dark="logo_cylance_dark.svg",
        product_vendor="Cylance",
        product_name="CylancePROTECT",
        publisher="Splunk",
        appid="e297b2aa-e103-4cc3-8cd9-14ee75d60308",
        python_version="3.13",
        fips_compliant=True,
        encrypt_cache_state=True,
        encrypt_ingest_state=True,
        asset_cls=Asset,
    )

    @app.test_connectivity()
    def test_connectivity(soar: SOARClient, asset: Asset) -> None:
        run_test_connectivity(soar, asset)

    return register_actions(app)


app = create_cylance_app()

if __name__ == "__main__":
    app.cli()
