#!/usr/bin/env bash
set -euo pipefail
APP_DIR=/opt/vyos-manager
DATA_DIR=/var/lib/vyos-manager
SERVICE_USER=vyos-manager
if [[ "$(id -u)" -ne 0 ]]; then echo "Run with sudo: sudo bash install.sh" >&2; exit 1; fi
command -v python3 >/dev/null || { echo "Install Python 3 first (Ubuntu: sudo apt install python3)" >&2; exit 1; }
if ! command -v snmpget >/dev/null 2>&1; then apt-get update; apt-get install -y snmp; fi
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"; fi
install -d -o root -g root -m 0755 "$APP_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
install -d -o root -g root -m 0755 /etc/vyos-manager
if [[ ! -e /etc/vyos-manager/snmp.env ]]; then install -o root -g root -m 0600 /dev/null /etc/vyos-manager/snmp.env; fi
install -o root -g root -m 0644 "$SCRIPT_DIR/app.py" "$APP_DIR/app.py"
install -o root -g root -m 0644 "$SCRIPT_DIR/ui.html" "$APP_DIR/ui.html"
cat >/etc/systemd/system/vyos-manager.service <<'UNIT'
[Unit]
Description=VyOS Fleet Manager read-only SNMP monitoring web app
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=vyos-manager
Group=vyos-manager
EnvironmentFile=-/etc/vyos-manager/snmp.env
Environment=VYOS_MANAGER_DB=/var/lib/vyos-manager/nodes.db
Environment=VYOS_MANAGER_PORT=80
Environment=VYOS_MANAGER_HOST=172.19.11.110
ExecStart=/usr/bin/python3 /opt/vyos-manager/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/vyos-manager
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable vyos-manager.service
systemctl restart vyos-manager.service
echo "Installed. Configure VYOS_MANAGER_SNMP_COMMUNITY in /etc/vyos-manager/snmp.env, restart the service, then open http://172.19.11.110/"
