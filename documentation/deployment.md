# Deployment and hardening notes

## Local

1. Install Node.js 18+.
2. Copy `.env.example` to `backend/node-api/.env` and replace `JWT_SECRET`.
3. Run `npm run install:all` and `npm run dev`.
4. Optionally install Python 3.10+ dependencies and run `python backend/flask-api/app.py`.

## Production checklist

- Put the frontend and API behind TLS; set a strict `FRONTEND_ORIGIN` rather than `*`.
- Use a secret manager for `JWT_SECRET`, LLM credentials, and threat-feed credentials.
- Replace the JSON adapter with MySQL and MongoDB adapters and use a queue for long-running jobs.
- Use secure, httpOnly, sameSite cookies or a BFF session instead of localStorage JWTs for a public deployment.
- Run the file analyzer in an isolated worker with resource limits; never make upload directories executable.
- Configure a URL allowlist, SSRF denylist, DNS pinning/revalidation, redirect limits, body-size limits, and outbound egress policy before enabling live checks.
- Add centralized logs/metrics, backup/restore drills, dependency scanning, SAST, DAST, and secret scanning to CI.
- Set a restrictive CSP, HSTS, secure CORS policy, CSRF protections for cookie sessions, and per-role authorization checks on every route.
