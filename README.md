# VyOS Fleet Manager

Ubuntu-hosted fleet dashboard for VyOS 1.4.4. It provides read-only SNMP monitoring, CPU/memory and throughput trends, local login with admin/viewer roles, HTTPS, and optional read-only SSH views for configuration and BGP status. The application does not send SNMP SETs or issue VyOS configuration commands.

## Install or update on Ubuntu

Extract the release archive and run:

    sudo bash install.sh

The installer installs SNMP and OpenSSH client tools if needed, installs the systemd service, and listens on HTTPS port 443 at 172.19.11.110. Port 80 redirects browser GET requests to HTTPS and rejects write requests. The IP must be assigned to the Ubuntu host. Permit TCP/443 from trusted management clients, TCP/80 if you want redirects, and UDP/161 from Ubuntu to the routers.

On a new install, the installer prompts for the first administrator username, display name, and password. Passwords must be at least 12 characters. No public sign-up is available. Admins create or remove admin/viewer accounts at **https://172.19.11.110/admin**; viewers can see telemetry, configuration, and BGP status but cannot add/remove routers or manage accounts.

The installer creates a self-signed TLS certificate for 172.19.11.110. HTTPS encrypts traffic, but browsers warn until you replace it with a certificate trusted by your clients. The service reads **/etc/vyos-manager/tls.crt** and **/etc/vyos-manager/tls.key**; keep the private key root-owned and readable only by the service group. After replacing either file, restart with **sudo systemctl restart vyos-manager**.

## Configure read-only SNMP

When adding a router in the web UI, enter its read-only community in the password-style SNMP community field. The value is sent over HTTPS, stored in the local SQLite database, and never returned by the API or shown on the dashboard. The database file is restricted to the service account (mode 0600); it is not encrypted at rest, so protect the Ubuntu host and its backups.

The per-router community overrides the optional global default. To configure that default on Ubuntu:

    sudoedit /etc/vyos-manager/snmp.env

Add:

    VYOS_MANAGER_SNMP_COMMUNITY=replace-with-your-read-only-community

Then restart:

    sudo systemctl restart vyos-manager
    sudo systemctl status vyos-manager

Do not commit real communities to GitHub or send them in chat. SNMPv2c communities are not encrypted on the network; restrict the management network and prefer SNMPv3 where available.

On each VyOS router, configure a read-only community and allow the manager IP using your router's own management process. The dashboard itself does not change router configuration. SNMPv2c communities are not encrypted on the network; restrict the management network and prefer SNMPv3 where available.

## Optional SSH configuration and BGP views

The Config and BGP buttons use SSH with fixed, read-only commands (show configuration commands and show ip bgp summary). The app does not accept arbitrary commands. Provision a dedicated SSH account/key on each router with only the access needed to run those show commands. Keep router-side authorization read-only; do not use this dashboard as a configuration tool.

Install the private key locally on Ubuntu, owned by root and readable by the service account, for example:

    sudo install -o root -g vyos-manager -m 0640 /path/to/verified-readonly-key /etc/vyos-manager/vyos_readonly_ed25519

Add verified router host keys to **/etc/vyos-manager/known_hosts**. Verify fingerprints through a trusted channel before trusting them; do not blindly trust an unverified ssh-keyscan result. Set the global account and paths in **/etc/vyos-manager/ssh.env**:

    VYOS_MANAGER_SSH_USER=vyos-readonly
    VYOS_MANAGER_SSH_KEY=/etc/vyos-manager/vyos_readonly_ed25519
    VYOS_MANAGER_SSH_KNOWN_HOSTS=/etc/vyos-manager/known_hosts

Make the env file root-owned and readable by the service group, then restart the service. If SSH is not configured, SNMP monitoring still works and the config/BGP views report that SSH is unavailable. Secrets in returned configuration are redacted before display; still treat the displayed configuration as sensitive.

## Install verified updates from the admin UI

The Admin page has Check for updates and Install verified update controls. Installation is enabled only when a stable GitHub Release contains the archive, SHA256SUMS, and SHA256SUMS.sig; the updater verifies the detached OpenSSL signature against a pinned public key, checks the archive hash and file list, then runs the fixed installer. The upgrade runs as a separate transient systemd job, keeps a backup under /var/backups/vyos-manager-updates, and restores the previous app files if installation fails.

Set up a release-signing key once. Keep the private key off the Ubuntu server and out of Git; put it only in the GitHub Actions secret. On a trusted maintainer workstation:

    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out vfm-release-private.pem
    openssl pkey -in vfm-release-private.pem -pubout -out update-public.pem
    gh secret set VFM_RELEASE_SIGNING_PRIVATE_KEY < vfm-release-private.pem

Install only the public key on the Ubuntu manager:

    sudo install -o root -g root -m 0644 update-public.pem /etc/vyos-manager/update-public.pem

Never send or commit vfm-release-private.pem. Protect GitHub tag/release permissions. The release workflow runs when a v* tag is pushed, builds the installer archive, signs its checksum manifest, and publishes all three release assets. For example, after committing the intended release:

    git tag v2.1.0
    git push origin v2.1.0

Re-run the installer once to install the root-owned updater helper and its systemd path-triggered service; the web service does not receive sudo privileges. Then open Admin → Check for updates; the install button appears only when the trusted key and signed release assets are available. The UI action installs the latest stable signed release; the helper performs verification again before making changes.

## Local operations

- URL: **https://172.19.11.110/**
- Service: **sudo systemctl status vyos-manager**
- Logs: **sudo journalctl -u vyos-manager -f**; updater: **sudo journalctl -u vyos-manager-upgrade.service**
- Data: **/var/lib/vyos-manager/nodes.db**
- SNMP settings: **/etc/vyos-manager/snmp.env** (root-only)
- SSH settings/key/known hosts: **/etc/vyos-manager/** (protect private keys)
- First admin bootstrap, if needed: **sudo -u vyos-manager /usr/bin/python3 /opt/vyos-manager/app.py create-admin**

This app exposes network inventory and configuration information. Keep it on a trusted management network, maintain backups of its data, and use a trusted TLS certificate for routine use.
