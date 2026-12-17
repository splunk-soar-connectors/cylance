### Troubleshooting Connection Issues

If access-token generation fails, check the configured credentials and ensure
the SOAR server clock is synchronized. Cylance authentication uses time-sensitive
JWTs.

After upgrading from the legacy connector, the first action obtains a fresh
access token automatically. If the API returns 401, the connector refreshes the
token and retries once. For rate-limit errors, wait 60 seconds before retrying.

### Make request

Use a relative API path, such as `/devices/v2`. The action uses the configured
Cylance region and authentication; external URLs and redirects are blocked.

- `headers`: JSON object of string values; authentication and Host headers are managed by the connector.
- `query_parameters`: JSON object or query string.
- `body`: JSON object, or an empty string for an empty body.
- `timeout`: positive whole seconds; defaults to 30.
- `verify_ssl`: certificate verification is required; `false` is rejected.

The action returns `status_code` and `response_body`, including HTTP 4xx/5xx
resource responses. Authentication, connection, and invalid-input errors fail
the action.

### Upgrading to 3.0

Requires SOAR 7.0.0+ and Python 3.13. Existing action parameters are retained.
Vendor response rows retain additional fields and values so usable data stays available when Cylance varies a response.

| Actions | Migration consideration |
| --- | --- |
| list endpoints, get system info, hunt file | IP/MAC element datapaths end in `.*`; values remain arrays. Update playbook datapath selections as needed. |
| get file info, get global list | `av_industry` is numeric or null. Update string-based comparisons. |
| get global list, list threats | Quoted `cylance_score` values are returned as numbers (for example, `"-0.900"` becomes `-0.9`). Use numeric comparisons in playbooks. Global-list scores can still be null. |
| Native table actions | Column labels/order follow SDK declarations; explicit legacy Status columns are removed. Read action status from the result. |
| get system info | `summary.id` is now populated. |

Get File verifies SHA-256, stages through the public Vault API, and limits the
archive download to 128 MiB and its extracted member to 512 MiB. Larger files
fail with a size-limit error.

SDK 8.0.2 is the validated conversion baseline. A major SDK upgrade requires
separate package and platform validation.
