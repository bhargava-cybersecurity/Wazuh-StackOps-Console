# Wazuh StackOps Console

A separate, lightweight SOC console for Wazuh alert triage, incident cases, and human-approved response playbooks.

## What it does

- Polls Wazuh Indexer alert indices and stores normalized alerts locally.
- Reads the current Wazuh vulnerability inventory and tracks remediation status and analyst notes per affected package and endpoint.
- Turns alerts into ticket-style cases with severity, status, assignee, linked alerts, and an append-only analyst notes timeline.
- Queues playbook runs for matching Wazuh rule IDs or manual triage.
- Requires an operator to approve or reject every run before sending a Wazuh active response.
- Restricts response commands to the server-side `WAZUH_ALLOWED_COMMANDS` allowlist.
- Records playbook run state, approver, response outcome, and Wazuh response payload.

The included starter playbook uses Wazuh's `firewall-drop` active response. It will only affect an agent after an operator approves a run, and the Wazuh manager must have that active response configured.

## Prerequisites

- Docker Engine with the Docker Compose v2 plugin.
- A separately deployed Wazuh Manager API and Wazuh Indexer reachable from the console API container.
- A Wazuh agent reporting to that Manager if you want to generate live alerts.

This repository deploys the StackOps console only; it does not install or manage Wazuh components. Install Wazuh separately by following the [official Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html). The Wazuh Dashboard is not required for this console.

## Install with Docker Compose

1. Clone the repository and enter its directory:

   ```sh
   git clone https://github.com/bhargava-cybersecurity/Wazuh-StackOps-Console.git
   cd Wazuh-StackOps-Console
   ```

2. Create a local environment file:

   ```sh
   cp .env.example .env
   ```

   Do not commit `.env`; configure the Wazuh connection values before starting.

3. Configure `.env`:
   - Set `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, and `WAZUH_INDEXER_PASSWORD` for an Indexer account with read access to the configured alert and vulnerability indices.
   - Keep `WAZUH_INDEXER_VERIFY_TLS=true`. For a private Indexer CA, configure `WAZUH_INDEXER_CA_BUNDLE` to the CA bundle path inside the API container.
   - Set `WAZUH_VULNERABILITY_INDEX` if your Wazuh vulnerability inventory uses an index pattern other than `wazuh-states-vulnerabilities-*`.
   - Set `WAZUH_API_URL`, `WAZUH_API_USERNAME`, and `WAZUH_API_PASSWORD` for the Wazuh API account. Keep TLS verification enabled and install the relevant CA certificates in the API container when using a private CA.
   - Keep `WAZUH_ALLOWED_COMMANDS` limited to response commands configured on the Manager. The API account should have only the permissions required for the features you enable.

   The example URLs use `host.docker.internal`. Change them if the Wazuh services use another address or Docker network; they must be reachable from the `api` container.

4. Build and start the console:

   ```sh
   docker compose up --build -d
   ```

5. Verify the services and API health endpoint:

   ```sh
   docker compose ps
   curl -fsS http://localhost:8080/api/health
   ```

6. Open [http://localhost:8080](http://localhost:8080). On first use, create the administrator username and password. After setup, create separate accounts for other operators from **Users**.

The API polls the Indexer at `WAZUH_POLL_INTERVAL_SECONDS`; use **Sync alerts** to request an immediate refresh. Alert records, cases, playbooks, and execution history are stored in the `stackops-data` Docker volume.
The web port is bound to localhost by default; use a secured reverse proxy and network controls if remote operator access is required.

To inspect API logs, run `docker compose logs -f api`. Stop the console with `docker compose down`; this keeps the `stackops-data` volume and its records.

### Connect to a Wazuh Docker network

If Wazuh runs in a separate Compose project and its Indexer is not published to the host, create `.env.wazuh` from `.env.wazuh.example`, enter an Indexer read account, and set `WAZUH_DOCKER_NETWORK` and `WAZUH_INDEXER_CA_HOST_FILE` in `.env`. The overlay loads `.env.wazuh` after `.env`, connects only the API to the external Wazuh network, and mounts the CA certificate read-only:

```sh
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up --build -d
```

It uses `https://wazuh.indexer:9200` and keeps TLS verification enabled. Use a dedicated read-only account in production. The Dashboard's `kibanaserver` service account may be used for a local test, but its permissions are broader than a purpose-built inventory reader.

### Synthetic demo records

For an offline test console, set `STACKOPS_DEMO_DATA=true` before starting the API. StackOps seeds two clearly labeled sample alerts and vulnerabilities once into its local database. Demo vulnerabilities are never counted as active Wazuh findings, and the UI identifies them as synthetic. Leave this setting false in production. When the Indexer is unavailable, the vulnerability view retains the last saved inventory and reports the source status instead of replacing it with an empty list.

### Wazuh connectivity

The Wazuh API target must expose `PUT /active-response` for approved playbook actions. The installed Wazuh 5.0.0-rc3 API tested with this project does not include that endpoint: alert ingestion, cases, and approval queuing work, but approving a run fails and is recorded as failed. Check the target API's specification before relying on response actions.

### Vulnerability management

Open **Vulnerabilities** in the console to fetch the current inventory from the configured Wazuh Indexer pattern. Findings can be searched and filtered by severity and tracking status. StackOps adds analyst workflow states that are not part of Wazuh's vulnerability inventory: acknowledged, in progress, awaiting maintenance, pending verification, risk accepted, false positive, resolved, and closed. Every state change requires an audit note and is attributed to the signed-in account. The console retains the last-seen finding details locally so teams can verify and close a finding after it disappears from Wazuh's active inventory.

StackOps does not install or remove packages. Remediate the affected endpoint using your approved patch-management process, then verify the next Wazuh inventory scan before marking the finding resolved or closed. Risk acceptance and false-positive decisions should include their justification in the audit note. A locally closed tracking item does not remove a vulnerability from Wazuh; Wazuh clears it from the active inventory after a scan confirms the package is no longer vulnerable.

### Verify the alert-to-case workflow

1. In the console, use **Sync alerts** and confirm alerts appear.
2. Create a case from an alert or link an alert to a new case.
3. Open the case ticket. Review its summary and linked alerts; add notes to the timeline with the investigation update. The signed-in account is recorded as the author.
4. Queue a playbook run from an alert and review it in the approvals/execution view.
5. Approve only after confirming the target Wazuh API exposes the active-response endpoint and the command is configured on the Manager.

The test deployment verified alert ingestion using a synthetic document written directly to the Indexer. That checks the Indexer-to-console path, not Wazuh log decoding or rule generation; use a real event from an enrolled agent to validate those stages.

## Screenshots

These workflow screenshots use synthetic example data. IP addresses shown are documentation-only addresses and must not be used as live block targets.

### Alerts and playbook queue

![Alert triage and playbook selection](docs/screenshots/alert-triage.png)

### Case ticket and analyst notes

![Ticket-style case details and analyst notes timeline](docs/screenshots/case-ticket.png)

### Approval workflow

![Human approval queue for response playbooks](docs/screenshots/approval-queue.png)

## Local development

Run the API from the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload --port 8000
```

Run the backend tests from the `backend` directory:

```sh
python -m unittest discover -s tests -v
```

In another terminal:

```sh
cd frontend
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). Set the Wazuh environment variables in the API process environment to enable ingestion and active responses.

## Safety and deployment notes

- The first administrator is created through the one-time setup endpoint. Passwords are PBKDF2-SHA256 hashed; opaque bearer tokens are stored only as hashes and expire after 12 hours.
- Roles are enforced by the API: viewers have read-only access, analysts can triage cases and vulnerability findings and manage approved response runs, and administrators can manage users and playbooks.
- Put the console behind HTTPS and restrict network access. The first administrator setup is disabled as soon as an account exists; protect the SQLite database and backups.
- Rule triggers create **pending approvals only**. They never execute actions automatically.
- Playbook commands are checked against the server-side allowlist, not trusted from browser input.
- Case notes and vulnerability updates are append-only/timestamped where applicable and attributed to the authenticated account, not a client-supplied name.
- Do not expose this console or its Wazuh API credentials to untrusted networks. Use least-privilege Wazuh accounts and review response-command configuration on the Wazuh manager.

## API overview

`GET /api/health` and `GET /api/auth/status` are public. Authenticated endpoints require `Authorization: Bearer <session-token>`.

- `POST /api/auth/setup` creates the first administrator only; `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET/POST /api/users`, `PATCH /api/users/{id}` (administrator only)

- `GET /api/alerts`, `POST /api/alerts/sync`
- `GET /api/vulnerabilities`, `POST /api/vulnerabilities/{finding_id}/status`
- `GET/POST /api/cases`, `GET/PATCH /api/cases/{id}`
- `POST /api/cases/{id}/notes`
- `GET/POST /api/playbooks`, `PUT /api/playbooks/{id}`
- `POST /api/playbooks/{id}/runs`, `GET /api/executions`
- `POST /api/executions/{id}/approve`, `POST /api/executions/{id}/reject`

## Current scope

This is a single-workspace MVP with local username/password accounts, role-based access, SQLite persistence, Wazuh Indexer polling, and allowlisted Wazuh active responses. It does not include SSO, distributed workers, or arbitrary workflow steps.
