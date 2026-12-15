# CyberShield X architecture

## Current runnable profile

The application uses an intentionally small local deployment so it can be evaluated without a database cluster:

```text
React/Vite console
       │ REST + WebSocket
       ▼
Express API gateway ── JWT auth / Zod validation / rate limit / audit log
       │
       ├─ URL intelligence
       ├─ passive website checks
       ├─ safe file triage
       ├─ user-provided network-flow analysis
       ├─ browser-first password audit
       ├─ threat-intelligence lookup
       │
       ├─ normalized event store (demo JSON adapter)
       ├─ deterministic central risk engine
       ├─ automatic incident manager
       ├─ PDF report service
       └─ optional Flask explainability service
```

`recordEvent()` is the integration seam. Every module produces the same event shape: `event_id`, `source_module`, `event_type`, `target`, `severity`, `confidence`, `risk_score`, `evidence`, `timestamp`, `related_indicators`, and `recommended_action`. It computes a stable fingerprint to suppress duplicate events, then creates or correlates an incident when the threshold is crossed and broadcasts both updates over WebSocket.

## Production persistence mapping

- MySQL owns identities, roles, assets, scan jobs, scan results, incidents, updates, reports, integrations, and settings.
- MongoDB owns high-volume security events, threat indicators, activity logs, and analysis history.
- The JSON adapter is only a single-process demo replacement. A production adapter must use transactions/idempotency keys around incident creation and event insertion.

## Security boundaries

URL and website checks are passive by default. The current implementation does not make outbound requests, so it cannot be used as a blind SSRF proxy. A future live adapter must validate the initial DNS result, reject loopback/private/link-local/cloud-metadata ranges, revalidate every redirect, enforce an allowlist in enterprise mode, cap response size, and use timeouts.

Uploaded files are decoded in memory, size-limited, signature checked, hashed, and never executed. Network Guardian accepts only user-provided flows. The assistant has read-only context and cannot invoke security actions.
