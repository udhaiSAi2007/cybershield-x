# Security engine contracts

The first runnable profile keeps the engine implementations in the Node API so the repository can start with one command. Each engine emits the same normalized event contract before the central risk engine stores it.

When splitting services for production, preserve these inputs/outputs:

- `POST /scan/url`: `{ url }` → structural URL result + normalized event.
- `POST /scan/website`: `{ url }` → passive checks + normalized event.
- `POST /scan/file`: `{ fileName, contentBase64 }` → hash/signature metadata + normalized event.
- `POST /scan/network`: `{ flows }` → flow statistics/anomalies + normalized event.

All external adapters should be configured by environment variables. Do not store provider credentials in source code. Live HTTP checks must retain the SSRF denylist and redirect revalidation described in `documentation/deployment.md`.
