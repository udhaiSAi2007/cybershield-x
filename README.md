# CyberShield X

CyberShield X is a defensive, demo-ready security operations platform built around one normalized event pipeline:

`React dashboard → Express API gateway → scanners → event normalizer → deterministic risk engine → incidents → WebSocket updates`

The repository is intentionally runnable without paid services or external databases. The local demo profile persists to a JSON store, while production-oriented MySQL and MongoDB schemas are included under `database/` for the next deployment phase.

## What works in this build

- Registration and login with bcrypt password hashing and JWT sessions.
- Command center with live risk metrics, alert feed, module health, and activity timeline.
- URL intelligence, passive website checks, safe file triage, password audit, network-flow analysis, and threat-intelligence lookup.
- Shared event normalization, transparent risk scoring, duplicate suppression, incident creation, status updates, and audit trail.
- Rule-based AI explanations with an optional Flask service boundary and optional provider adapter.
- WebSocket event updates for new scans and incident changes.
- PDF report generation for the latest scan or a selected incident.
- MySQL/MongoDB design artifacts, native C/C++/Java reference utilities, API contracts, and smoke tests.

## Quick start

Requirements: Node.js 18+ and npm. Python 3.10+ is optional for the Flask AI service.

```powershell
npm run install:all
Copy-Item .env.example backend/node-api/.env
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). The seeded demo account is:

- Email: `demo@cybershield.local`
- Password: `DemoPass123!`

To run the optional AI service in a second terminal:

```powershell
python -m pip install -r backend/flask-api/requirements.txt
python backend/flask-api/app.py
```

The frontend and API can still run when Python or the AI service is unavailable; the API uses the same explainable local fallback.

## Verification

```powershell
npm test
```

The smoke test exercises health, authentication, URL scanning, event creation, incident creation, and dashboard aggregation. For API exploration, see `documentation/api.md`.

## Safety boundary

Scans are passive and defensive by default. URL scanning parses the submitted URL and analyzes observable structure; live HTTP checks are disabled unless explicitly enabled. File triage never executes uploads, limits payload size, uses signature checks, and keeps uploads outside the public directory. Network Guardian analyzes user-provided flow data only. No credential theft, brute force, exploit execution, or unauthorized interception is implemented.

## Architecture and next production steps

See:

- `documentation/architecture.md` for service boundaries and event flow.
- `documentation/deployment.md` for production hardening and database migration.
- `database/mysql/schema.sql` and `database/mongodb/collections.js` for persistence design.
- `native-engines/README.md` for C/C++/Java responsibilities and build commands.

The JSON store is a deliberate local/demo adapter, not a claim that JSON is suitable for multi-instance production deployment.
