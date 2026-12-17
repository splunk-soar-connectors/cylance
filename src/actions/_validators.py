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
"""Validation helpers for Cylance inputs and response fields."""

from uuid import UUID
import math
import re
from soar_sdk.exceptions import ActionFailure


def normalize_uuid(value: str) -> str:
    """Return a canonical UUID or raise ValueError for an invalid identifier."""
    return str(UUID(value))


def validate_limit(limit):
    """Preserve optional/unbounded limits and reject nonpositive/noninteger values."""
    if limit is None or limit == "":
        return None
    if isinstance(limit, bool) or not str(limit).isdigit() or int(limit) <= 0:
        raise ValueError("Please provide a non-zero positive integer in limit")
    return int(limit)


def validate_sha256(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
        raise ValueError(
            "Expected a SHA-256 hash with exactly 64 hexadecimal characters"
        )
    return value


def validate_action_hash(value: str) -> str:
    try:
        return validate_sha256(value)
    except ValueError as exc:
        raise ActionFailure(str(exc)) from None


def normalize_numeric_score(item, *, nullable=False):
    """Normalize a score before the permissive output retains the response."""
    value = item.get("cylance_score")
    if value is None and nullable:
        return item
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            raise ActionFailure("Invalid numeric Cylance score") from None
        if not math.isfinite(value):
            raise ActionFailure("Invalid numeric Cylance score")
        return {**item, "cylance_score": value}
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ActionFailure("Invalid numeric Cylance score")
    return item
