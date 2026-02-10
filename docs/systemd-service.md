# Mini-ZTNA Connector Systemd Service (How It Is Created and Runs)

This project installs the connector as a systemd service. The service is created by the installer script that the backend serves, and it runs the connector CLI in continuous mode.

## 1) Where the service file comes from

The backend exposes an install script at:

- `/connector/setup.sh`

That script is embedded in:

- `oidc-login-go/main.go`

When you run the one-line install command from the admin page, it downloads and executes that script. The script writes the systemd unit file to:

- `/etc/systemd/system/connector.service`

A copy of the same unit definition also exists in the repo at:

- `systemd/connector.service`

## 2) The exact systemd unit content

The installer writes a unit that runs `connector-cli` like this:

```ini
[Unit]
Description=Mini-ZTNA Connector (Prototype)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mini-ztna-connector
Group=mini-ztna-connector
ExecStart=/usr/local/bin/connector-cli \
  --config /etc/mini-ztna/connector.conf \
  --identity /var/lib/mini-ztna/identity.bin
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## 3) What the installer script does

When the install command runs, the script does the following:

1. Creates a system user `mini-ztna-connector`
2. Downloads the connector CLI to `/usr/local/bin/connector-cli`
3. Writes config file `/etc/mini-ztna/connector.conf`
4. Bootstraps connector identity into `/var/lib/mini-ztna/identity.bin`
5. Writes `/etc/systemd/system/connector.service`
6. Runs:
   - `systemctl daemon-reload`
   - `systemctl enable connector.service`
   - `systemctl start connector.service`

## 4) How the connector runs

When `connector.service` starts, it executes:

```
/usr/local/bin/connector-cli --config /etc/mini-ztna/connector.conf --identity /var/lib/mini-ztna/identity.bin
```

`connector-cli` then:

1. Reads the config and identity files
2. Authenticates to the controller (`/connector/bootstrap`)
3. Stays running and re-authenticates periodically (heartbeat)

This is why systemd shows the service as active while it runs.

## 5) Useful commands

```bash
systemctl status connector.service
journalctl -u connector.service -n 200 --no-pager
systemctl restart connector.service
```

## 6) Important files and paths

- Service unit: `/etc/systemd/system/connector.service`
- Connector binary: `/usr/local/bin/connector-cli`
- Config: `/etc/mini-ztna/connector.conf`
- Identity: `/var/lib/mini-ztna/identity.bin`
- Repo reference unit: `systemd/connector.service`

---

If you want to change how the service runs, edit the unit file and then run:

```bash
sudo systemctl daemon-reload
sudo systemctl restart connector.service
```
