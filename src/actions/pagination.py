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
"""Fetch bounded Cylance pages using an ordinary authenticated HTTPX client."""

from soar_sdk.exceptions import ActionFailure
from ._validators import validate_limit, validate_sha256


def _page_number(payload, *names):
    values = [payload[name] for name in names if payload.get(name) is not None]
    if not values:
        return None
    if any(isinstance(value, bool) or not str(value).isdigit() for value in values):
        raise ActionFailure("Cylance API returned invalid pagination metadata")
    numbers = [int(value) for value in values]
    if len(set(numbers)) != 1:
        raise ActionFailure("Cylance API returned inconsistent pagination metadata")
    return numbers[0]


def paginate(client, endpoint, *, params=None, limit=None, require_complete=False):
    try:
        limit = validate_limit(limit)
    except ValueError as exc:
        raise ActionFailure(str(exc)) from exc
    if require_complete and limit is not None:
        raise ActionFailure("A limited result cannot establish complete list absence")
    items = []
    query = dict(params or {})
    page = 0
    expected_pages = None
    expected_total = None
    seen_hashes = set()
    while True:
        page += 1
        # Verified global-list and resource APIs use these names. The documented
        # global-list pageNumber/pageSize aliases are ignored by observed tenants.
        query.update(page=page, page_size=200)
        payload = client.get(endpoint, params=query).json()
        if not isinstance(payload, dict):
            raise ActionFailure("Cylance API returned an invalid page object")
        current = payload.get("page_items")
        if current is None:
            current = []
        if not isinstance(current, list) or any(
            not isinstance(item, dict) for item in current
        ):
            raise ActionFailure("Cylance API returned an invalid page_items list")
        number = _page_number(payload, "page_number", "pageNumber")
        pages = _page_number(payload, "total_pages", "totalPages")
        total = _page_number(payload, "total_number_of_items", "totalNumberOfItems")
        if number is not None and number != page:
            raise ActionFailure("Cylance API did not return the requested page")
        if pages is not None:
            if (pages == 0 and current) or (pages > 0 and page > pages):
                raise ActionFailure("Cylance API returned an inconsistent page count")
            if expected_pages is not None and pages != expected_pages:
                raise ActionFailure(
                    "Cylance page count changed during pagination; retry the action"
                )
            expected_pages = pages
        if total is not None:
            if expected_total is not None and total != expected_total:
                raise ActionFailure(
                    "Cylance item count changed during pagination; retry the action"
                )
            expected_total = total
        if require_complete:
            if number is None:
                raise ActionFailure(
                    "Cylance API did not confirm the requested verification page"
                )
            for item in current:
                digest = item.get("sha256")
                if not isinstance(digest, str):
                    raise ActionFailure(
                        "Cylance API returned an invalid hash in list verification"
                    )
                try:
                    validate_sha256(digest)
                except ValueError:
                    raise ActionFailure(
                        "Cylance API returned an invalid hash in list verification"
                    ) from None
                if digest.lower() in seen_hashes:
                    raise ActionFailure(
                        "Cylance API repeated a hash during list verification"
                    )
                seen_hashes.add(digest.lower())
        items.extend(current)
        if len(items) > 10000:
            raise ActionFailure(
                "Pagination exceeded the safety limit of 10000 items. Provide a smaller limit."
            )
        if limit and len(items) >= limit:
            return items[:limit]
        if expected_total is not None and len(items) > expected_total:
            raise ActionFailure("Cylance API returned an inconsistent item count")
        has_later = expected_pages is not None and page < expected_pages
        if has_later:
            if not current:
                raise ActionFailure(
                    "Cylance API returned an empty page before the advertised last page"
                )
        elif expected_pages is not None or (
            expected_total is not None and len(items) == expected_total
        ):
            if expected_total is not None and len(items) != expected_total:
                raise ActionFailure(
                    "Cylance API returned incomplete pagination results"
                )
            if require_complete and payload.get("page_items") is None and total != 0:
                raise ActionFailure(
                    "Cylance API did not provide verification rows or a zero item count"
                )
            return items
        elif len(current) < 200:
            if expected_total is not None and len(items) < expected_total:
                if not current:
                    raise ActionFailure(
                        "Cylance API returned incomplete pagination results"
                    )
            else:
                if require_complete:
                    raise ActionFailure(
                        "Cylance API did not provide complete pagination metadata"
                    )
                return items
        if len(items) >= 10000 or page >= 10000:
            raise ActionFailure(
                "Pagination exceeded the safety limit of 10000 items. Provide a smaller limit."
            )
