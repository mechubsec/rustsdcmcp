# Source for SRX security event logs (IPS, screen/DoS, firewall)

Research for issue #339, 2026-12-04. Outcome: **no supported SDC read API exists; this server does not expose a security-log tool.**

## What was searched

- Vendored spec `docs/sdc-api/security-director-cloud-apis-openapi3.json` (234 paths, tags listed in the spec). Path names matching log, event, audit, report, insight, threat, alert, monitor: none. Only status endpoints (tunnel counts, cluster interface status, RMA state, policy state, L2 cluster status) match "stat", and none return security events.
- Juniper public docs (Security Director Cloud): events are in the portal only (Monitor > Logs: All Events, IPS Events, IPsec Events); the only API-adjacent log feature documented is audit logs, which cover admin tasks done through the GUI/API, not traffic or IPS events. Logs can be exported from the portal as CSV (last week, last month or a custom range; trial limited to one week). Security Director Cloud Insights is a portal feature plus an on-prem collector for third-party logs; no public API found.
- A REST log API (log-scoop aggregation, time-line and search endpoints) exists for Junos Space Security Director with a Log Collector. It is a different product and not available in SDC.

Not verified: an undocumented or private-preview logs API, which Juniper support could confirm.

## Comparison

| Option | Holds | History | Auth | Where it belongs |
|---|---|---|---|---|
| SDC logging API | n/a, not published | n/a | n/a | n/a |
| SDC portal export (CSV) | All/IPS/IPsec events | week, month, custom (retention per subscription) | portal login, manual | not automatable |
| Security Director Insights | enriched events, third-party logs | portal-defined | portal | no public API |
| Syslog collector (SRX streams RT_LOG, RT_IDP, RT_SCREEN directly) | everything the device logs | as long as the collector retains | collector-defined | separate server |

## Recommendation

Use a syslog collector (or the SIEM the lab already runs) as the history source, queried by a separate read-only MCP server, not rustsdcmcp, because SDC offers nothing to proxy and a collector needs its own credentials and retention policy. Until then, `execute_junos_command` against the device (`show security idp attack table`, `show log`) covers recent events only; device logs rotate. Follow-up issue tracks the collector tool.
