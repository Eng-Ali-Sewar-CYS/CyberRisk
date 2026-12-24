# API reference

Local base URL: http://127.0.0.1:8090

Requests use JSON Content-Type application/json, except CSV export which returns an attached file. POST /api/login takes username/password, returns role and CSRF and sets a session cookie. All other POST requests need the cookie and X-CSRF-Token. All reads require a valid session.

| Method | Path | Input / result |
|---|---|---|
| POST | /api/login | username, password |
| GET | /api/me | username, role, csrf |
| POST | /api/logout | {} |
| GET | /api/overview | Dashboard including exposure matrix |
| GET | /api/report | Status totals and owner breakdown |
| GET | /api/assets | Inventory |
| POST | /api/assets | name, type, owner, criticality, exposed, notes |
| POST | /api/assets/{id} | Full asset edit |
| GET | /api/findings | Optional q, severity, status, asset_id filters; max 500 |
| POST | /api/findings | asset_id, reference, title, base_score, exploited, evidence, remediation, assignee, due |
| GET | /api/findings/{id} | Finding and history |
| POST | /api/findings/{id}/edit | Full finding fields except asset_id; note required |
| POST | /api/findings/{id}/status | status, note required |
| POST | /api/findings/{id}/note | note required |
| POST | /api/import | csv: string |
| GET | /api/export | Attachment: CSV register |
| POST | /api/demo | {} |
| GET | /api/users | Admin only |
| POST | /api/users | Admin only; username, password, role |
| GET | /api/audit | Admin only; latest 500 entries |

Asset types: server, workstation, network, application, cloud, other.
Statuses: open, in_progress, resolved, accepted.
Priority tiers: critical, high, medium, low.
Admin-only operations: accepting a finding, changing an accepted finding's status or details, creating users and viewing audit history.
Viewer is read-only except session logout.

Successful calls return 200. Errors return JSON error with HTTP 400 (invalid data), 401 (authentication), 403 (authorization/CSRF/origin), 404 (missing resource), 409 (duplicate/conflict), 413 (body size), 415 (content type), or 429 (login throttling).
