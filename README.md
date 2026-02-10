# Mini-ZTNA Prototype (Go)

This prototype extends the existing `oidc-login-go` app with admin tokens, connector registration,
Twingate-style install command, and TCP resource management.
Any successful OIDC login is treated as admin (rule 1).

SQLite is used for persistence (tokens, connectors, resources, and revocation flags).

## Run the Admin Backend

1. Set Google OIDC env variables:

```bash
export GOOGLE_CLIENT_ID="YOUR_CLIENT_ID"
export GOOGLE_CLIENT_SECRET="YOUR_CLIENT_SECRET"
```

2. (Optional) Set the SQLite file path:

```bash
export DB_PATH="/mnt/devDrive/santhosh/mini-ztna/mini-ztna.db"
```

3. Build the connector CLI for download by the installer:

```bash
cd /mnt/devDrive/santhosh/mini-ztna/connector-cli
go build -o /tmp/connector-cli
```

4. Start the server:

```bash
cd /mnt/devDrive/santhosh/mini-ztna/oidc-login-go
go run .
```

5. Open the UI:

- Login: http://localhost:9090/
- Profile: http://localhost:9090/profile
- Admin: http://localhost:9090/admin

The admin page will display **admin access/refresh tokens once**, and lets you register a connector.

## Register a Connector (Admin UI)

1. Go to `http://localhost:9090/admin`
2. Fill in **Connector Name** and optional **Comment**
3. After submission you will see:
   - `connector_id`
   - `access_token`
   - `refresh_token`
   - **Single install command** (Twingate-style)

These connector tokens are **displayed once**.

## Twingate-Style Install Command

The admin page provides a single command like:

```bash
curl "http://localhost:9090/connector/setup.sh" | sudo \
MINI_ZTNA_CONNECTOR_ID="<id>" \
MINI_ZTNA_ACCESS_TOKEN="<token>" \
MINI_ZTNA_REFRESH_TOKEN="<token>" \
MINI_ZTNA_CONTROLLER_URL="http://localhost:9090" \
bash
```

This command:
- Downloads the connector CLI from the controller
- Writes `/etc/mini-ztna/connector.conf`
- Bootstraps `/var/lib/mini-ztna/identity.bin`
- Installs and starts the systemd service

## Admin Resources (TCP)

Add resources from the admin page. Each resource has:
- `name`
- `host`
- `port`
- `allowed_cidr`

Connectors can fetch them from:
- `GET /connector/resources`

## API Endpoints (Backend)

- `GET /admin` – Admin UI with tokens + connector registration + resources
- `POST /admin/connector/register` – Create connector identity + tokens
- `POST /admin/resource/add` – Add a TCP resource
- `POST /connector/bootstrap` – Validate connector access token
- `POST /connector/refresh` – Rotate connector access token
- `GET /connector/resources` – List TCP resources
- `GET /connector/setup.sh` – Installer script
- `GET /connector/cli/download` – Connector CLI binary (requires `/tmp/connector-cli`)
# MINI-ZTNA-
