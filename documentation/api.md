# API contract (local profile)

Base URL: `http://localhost:4000/api`.

Authenticated routes use `Authorization: Bearer <JWT>`.

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Service health |
| POST | `/auth/register` | Create analyst account |
| POST | `/auth/login` | Start analyst session |
| GET | `/dashboard` | Metrics, alerts, trends, module health |
| GET | `/events` | Normalized event feed |
| GET/PATCH | `/incidents`, `/incidents/:id` | Incident queue and updates |
| POST | `/scan/url` | Passive URL intelligence |
| POST | `/scan/website` | Passive website posture checks |
| POST | `/scan/file` | Safe base64 file triage |
| POST | `/scan/network` | User-provided flow analysis |
| POST | `/scan/password` | Derived password strength event |
| GET/POST | `/threat-intelligence`, `/threat-intelligence/lookup` | Indicator data and lookup |
| POST | `/assistant` | Read-only evidence-bound explanation |
| GET/POST | `/reports`, `/reports/:id/download` | PDF report metadata/download |

## Normalized event example

```json
{
  "event_id": "evt_…",
  "source_module": "url-intelligence",
  "event_type": "url.analysis",
  "target": "https://example.com",
  "severity": "low",
  "confidence": 0.72,
  "risk_score": 18,
  "evidence": [{ "type": "transport", "key": "no_https", "value": "http:" }],
  "timestamp": "2026-12-15T10:00:00.000Z",
  "related_indicators": ["no_https"],
  "recommended_action": "Review the submitted URL…"
}
```
