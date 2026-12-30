#!/usr/bin/env bash
set -euo pipefail
APP_DIR=/opt/vyos-manager
DATA_DIR=/var/lib/vyos-manager
SERVICE_USER=vyos-manager
PUBLIC_IP=172.19.11.110
if [[ "$(id -u)" -ne 0 ]]; then echo "Run with sudo: sudo bash install.sh" >&2; exit 1; fi
command -v python3 >/dev/null || { echo "Install Python 3 first (Ubuntu: sudo apt install python3)" >&2; exit 1; }
if ! command -v snmpget >/dev/null 2>&1 || ! command -v ssh >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then apt-get update; apt-get install -y snmp openssh-client openssl curl; fi
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"; fi
install -d -o root -g root -m 0755 "$APP_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
install -d -o root -g "$SERVICE_USER" -m 0750 /etc/vyos-manager
for f in app.py ui.html login.html admin.html; do install -o root -g root -m 0644 "$SCRIPT_DIR/$f" "$APP_DIR/$f"; done
install -d -o root -g root -m 0755 /usr/local/sbin
install -o root -g root -m 0750 "$SCRIPT_DIR/update.sh" /usr/local/sbin/vyos-manager-upgrade
cat >/etc/systemd/system/vyos-manager-upgrade.service <<'UNIT'
[Unit]
Description=Verify and install a signed VyOS Fleet Manager release
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=root
ExecStart=/usr/local/sbin/vyos-manager-upgrade --worker
TimeoutStartSec=30min
UNIT
cat >/etc/systemd/system/vyos-manager-upgrade.path <<'UNIT'
[Unit]
Description=Watch for an authorized Fleet Manager upgrade request
[Path]
PathExists=/var/lib/vyos-manager/update-request
Unit=vyos-manager-upgrade.service
[Install]
WantedBy=multi-user.target
UNIT
if [[ ! -e /etc/vyos-manager/snmp.env ]]; then install -o root -g root -m 0600 /dev/null /etc/vyos-manager/snmp.env; fi
if [[ ! -s /etc/vyos-manager/tls.crt || ! -s /etc/vyos-manager/tls.key ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -keyout /etc/vyos-manager/tls.key -out /etc/vyos-manager/tls.crt -subj "/CN=$PUBLIC_IP" -addext "subjectAltName=IP:$PUBLIC_IP" >/dev/null 2>&1
  chown root:"$SERVICE_USER" /etc/vyos-manager/tls.key; chmod 0640 /etc/vyos-manager/tls.key
  chown root:root /etc/vyos-manager/tls.crt; chmod 0644 /etc/vyos-manager/tls.crt
fi
cat >/etc/systemd/system/vyos-manager.service <<'UNIT'
[Unit]
Description=VyOS Fleet Manager read-only monitoring dashboard
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=vyos-manager
Group=vyos-manager
EnvironmentFile=-/etc/vyos-manager/snmp.env
EnvironmentFile=-/etc/vyos-manager/ssh.env
Environment=VYOS_MANAGER_DB=/var/lib/vyos-manager/nodes.db
Environment=VYOS_MANAGER_PORT=443
Environment=VYOS_MANAGER_HTTP_PORT=80
Environment=VYOS_MANAGER_HOST=172.19.11.110
Environment=VYOS_MANAGER_PUBLIC_HOST=172.19.11.110
Environment=VYOS_MANAGER_TLS_CERT=/etc/vyos-manager/tls.crt
Environment=VYOS_MANAGER_TLS_KEY=/etc/vyos-manager/tls.key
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
systemctl enable --now vyos-manager-upgrade.path
systemctl enable vyos-manager.service
systemctl restart vyos-manager.service
for _ in $(seq 1 20); do systemctl is-active --quiet vyos-manager.service && break; sleep 1; done
if ! systemctl is-active --quiet vyos-manager.service; then systemctl status vyos-manager.service --no-pager; exit 1; fi
COUNT="$(runuser -u "$SERVICE_USER" -- /usr/bin/python3 "$APP_DIR/app.py" user-count)"
if [[ "$COUNT" == "0" ]]; then echo "Create the initial administrator account:"; runuser -u "$SERVICE_USER" -- /usr/bin/python3 "$APP_DIR/app.py" create-admin; fi
echo "Installed. Open https://$PUBLIC_IP/ (self-signed certificate warning until replaced with a trusted certificate)."
echo "SNMP settings: sudoedit /etc/vyos-manager/snmp.env"
echo "Optional read-only SSH setup: /etc/vyos-manager/ssh.env, SSH key, and verified known_hosts file."
