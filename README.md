# Wazuh StackOps Console

A separate, lightweight SOC console for Wazuh alert triage, incident cases, and human-approved response playbooks.

## What it does

- Polls Wazuh Indexer alert indices and stores normalized alerts locally.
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

2. Create a local environment file and generate the console API key:

   ```sh
   cp .env.example .env
   openssl rand -hex 32
   ```

   Put the generated value in `APP_API_KEY` in `.env`. Do not commit `.env`.

3. Configure `.env`:
   - Set `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, and `WAZUH_INDEXER_PASSWORD` for an Indexer account with read access to the configured alert index.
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

6. Open [http://localhost:8080](http://localhost:8080) and enter the `APP_API_KEY`.

The API polls the Indexer at `WAZUH_POLL_INTERVAL_SECONDS`; use **Sync alerts** to request an immediate refresh. Alert records, cases, playbooks, and execution history are stored in the `stackops-data` Docker volume.
The web port is bound to localhost by default; use a secured reverse proxy and network controls if remote operator access is required.

To inspect API logs, run `docker compose logs -f api`. Stop the console with `docker compose down`; this keeps the `stackops-data` volume and its records.

### Wazuh connectivity

The Wazuh API target must expose `PUT /active-response` for approved playbook actions. The installed Wazuh 5.0.0-rc3 API tested with this project does not include that endpoint: alert ingestion, cases, and approval queuing work, but approving a run fails and is recorded as failed. Check the target API's specification before relying on response actions.

### Verify the alert-to-case workflow

1. In the console, use **Sync alerts** and confirm alerts appear.
2. Create a case from an alert or link an alert to a new case.
3. Open the case ticket. Review its summary and linked alerts; add analyst notes to the timeline with the analyst name and investigation update.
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
export APP_API_KEY="$(openssl rand -hex 32)"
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

- The API refuses to start without a sufficiently long `APP_API_KEY`. The browser keeps the shared key in session storage; disconnecting clears it.
- Put the console behind HTTPS and restrict network access. The API key is a shared credential, not per-user authentication; the approver name is an audit label, not identity verification.
- Rule triggers create **pending approvals only**. They never execute actions automatically.
- Playbook commands are checked against the server-side allowlist, not trusted from browser input.
- Case notes are append-only and timestamped. Analyst names are self-reported audit labels, not verified identities.
- Do not expose this console or its Wazuh API credentials to untrusted networks. Use least-privilege Wazuh accounts and review response-command configuration on the Wazuh manager.

## API overview

All `/api/*` routes except `/api/health` require the `X-API-Key` header.

- `GET /api/alerts`, `POST /api/alerts/sync`
- `GET/POST /api/cases`, `GET/PATCH /api/cases/{id}`
- `POST /api/cases/{id}/notes`
- `GET/POST /api/playbooks`, `PUT /api/playbooks/{id}`
- `POST /api/playbooks/{id}/runs`, `GET /api/executions`
- `POST /api/executions/{id}/approve`, `POST /api/executions/{id}/reject`

## Current scope

This is a single-workspace MVP: one shared API key, SQLite persistence, Wazuh Indexer polling, and allowlisted Wazuh active responses. It does not yet include multi-user roles, SSO, distributed workers, or arbitrary workflow steps.
