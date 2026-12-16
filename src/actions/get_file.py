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
import hashlib
import ipaddress
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from zipfile import ZipFile
import httpx2
from pydantic import ConfigDict, NonNegativeInt
from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from .response import get_api_payload
from ._validators import SHA256
from ..asset import Asset
from ..auth import get_authenticated_cylance_client


class GetFileParams(Params):
    hash: SHA256 = Param(
        description="SHA256 hash of file to download",
        primary=True,
        cef_types=["sha256"],
    )


class GetFileSummary(ActionOutput):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, hide_input_in_errors=True
    )

    name: str = OutputField()
    size: NonNegativeInt = OutputField()
    vault_id: str = OutputField(cef_types=["sha1", "vault id"], column_name="Vault ID")


CYLANCE_DOWNLOAD_HOST = "cylanceephemeralfilestore.s3.amazonaws.com"
MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024


def allowed_download_url(url: str, base_url: str) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme == "https"
            and parsed.hostname in {urlsplit(base_url).hostname, CYLANCE_DOWNLOAD_HOST}
            and (parsed.port in (None, 443))
            and (parsed.username is None)
            and (parsed.password is None)
        )
    except ValueError:
        return False


def download_origin_description(url: str) -> str:
    """Describe an origin without disclosing signed URL or userinfo contents."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
        if not hostname or not parsed.scheme:
            return "malformed origin"
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            if not re.fullmatch("[A-Za-z0-9.-]+", hostname):
                return "malformed origin"
        if port is None:
            port = {"https": 443, "http": 80}.get(parsed.scheme)
        return f"scheme={parsed.scheme}, hostname={hostname}, port={port}"
    except (TypeError, ValueError):
        return "malformed origin"


def extract_archive(
    archive_path: Path,
    directory: Path,
    expected_hash: str,
    *,
    max_bytes=MAX_EXTRACTED_BYTES,
):
    try:
        with ZipFile(archive_path) as archive:
            members = [member for member in archive.infolist() if not member.is_dir()]
            if len(members) != 1:
                raise ActionFailure(
                    "Expected exactly one file in the downloaded archive"
                )
            member = members[0]
            name = Path(member.filename).name
            if not name or member.filename != name:
                raise ActionFailure("Archive contains an unsafe file name")
            if member.file_size > max_bytes:
                raise ActionFailure("Extracted file exceeds the configured byte limit")
            extraction_directory = directory / "extracted"
            extraction_directory.mkdir(exist_ok=True)
            destination = extraction_directory / name
            digest = hashlib.sha256()
            written = 0
            with (
                archive.open(member, pwd=b"infected") as source,
                destination.open("wb") as output,
            ):
                while chunk := source.read(1024 * 1024):
                    written += len(chunk)
                    if written > max_bytes:
                        raise ActionFailure(
                            "Extracted file exceeds the configured byte limit"
                        )
                    digest.update(chunk)
                    output.write(chunk)
    except ActionFailure:
        raise
    except Exception as exc:
        raise ActionFailure(f"Error extracting zip file: {exc!s}") from exc
    if digest.hexdigest().lower() != expected_hash.lower():
        raise ActionFailure("Downloaded file SHA-256 does not match the requested hash")
    return destination


def download_archive(url, archive_path, *, max_bytes=MAX_DOWNLOAD_BYTES):
    """Stream a previously approved URL without forwarding Cylance credentials."""
    try:
        with httpx2.stream(
            "GET",
            url,
            timeout=30,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
        ) as response:
            if response.status_code != 200:
                raise ActionFailure(
                    f"File download failed with HTTP status {response.status_code}"
                )
            length = response.headers.get("content-length", "")
            if length.isdigit() and int(length) > max_bytes:
                raise ActionFailure(
                    "Downloaded archive exceeds the configured byte limit"
                )
            received = 0
            with archive_path.open("wb") as destination:
                for chunk in response.iter_bytes(chunk_size=1024 * 1024):
                    received += len(chunk)
                    if received > max_bytes:
                        raise ActionFailure(
                            "Downloaded archive exceeds the configured byte limit"
                        )
                    destination.write(chunk)
    except httpx2.TimeoutException:
        raise ActionFailure("Error downloading file: request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error downloading file: connection failed") from None


def download_to_vault(url, base_url, expected_hash, soar):
    if not isinstance(url, str) or not url:
        raise ActionFailure("Cylance returned a missing or invalid file download URL")
    if not allowed_download_url(url, base_url):
        raise ActionFailure(
            f"Cylance returned an unapproved file download URL ({download_origin_description(url)})"
        )
    try:
        staging_directory = soar.vault.get_vault_tmp_dir()
    except Exception:
        raise ActionFailure(
            "Unable to prepare Vault staging. Check Vault storage and permissions."
        ) from None
    with TemporaryDirectory(
        prefix="cylance-", dir=staging_directory
    ) as temporary_directory:
        directory = Path(temporary_directory)
        archive = directory / "download.zip"
        download_archive(url, archive)
        extracted = extract_archive(archive, directory, expected_hash)
        size = extracted.stat().st_size
        try:
            vault_id = soar.vault.add_attachment(
                soar.get_executing_container_id(), str(extracted), extracted.name
            )
        except Exception:
            raise ActionFailure(
                "Error adding file to vault. Check container access, Vault storage and permissions."
            ) from None
        if not isinstance(vault_id, str) or not vault_id:
            raise ActionFailure("Error adding file to vault: no Vault ID was returned")
        return (vault_id, extracted.name, size)


def get_file(
    params: GetFileParams, soar: SOARClient, asset: Asset
) -> list[ActionOutput]:
    try:
        with get_authenticated_cylance_client(asset) as client:
            http_response = client.get(f"/threats/v2/download/{params.hash}")
            response = get_api_payload(http_response)
            try:
                vault_id, name, size = download_to_vault(
                    response.get("url"), str(client.base_url), params.hash, soar
                )
            except ActionFailure as exc:
                raise ActionFailure(f"Failed to add file to vault: {exc}") from exc
        soar.set_summary(GetFileSummary(vault_id=vault_id, name=name, size=size))
        soar.set_message("Successfully added file to vault")
        return []
    except OSError:
        raise ActionFailure(
            "Unable to stage the downloaded file. Check Vault storage and permissions."
        ) from None
    except httpx2.TimeoutException:
        raise ActionFailure("Cylance API request timed out") from None
    except httpx2.RequestError:
        raise ActionFailure("Error connecting to the Cylance API") from None
