# VyOS Fleet Manager — SNMP monitoring MVP

Ubuntu-hosted, read-only dashboard for VyOS 1.4.4. It displays SNMP reachability, system name/description, uptime, interface state and byte counters; CPU and memory appear when the router exposes relevant HOST-RESOURCES-MIB objects. Trend charts show CPU/memory and aggregate receive/send throughput, derived from interface counters. Samples are collected while the dashboard is open, every 30 seconds, and retained for 24 hours. The app does not send SNMP SETs or change VyOS configuration.

## Install or update on Ubuntu

Extract the archive, then from the extracted directory run:

    sudo bash install.sh

The installer installs the Ubuntu snmp package if missing, installs the app as a systemd service, binds it to 172.19.11.110:80, and creates a root-only environment file. That management IP must be assigned to this Ubuntu host.

## Configure a read-only SNMP community

This MVP uses the same community string for all monitored routers. Set it locally on the Ubuntu host; do not send it in chat or put it in the browser:

    sudoedit /etc/vyos-manager/snmp.env

Add one line, replacing the example with your own read-only community:

    VYOS_MANAGER_SNMP_COMMUNITY=replace-with-your-read-only-community

Save, then restart the service:

    sudo systemctl restart vyos-manager
    sudo systemctl status vyos-manager

On each VyOS 1.4.4 router, configure read-only SNMP access and allow the Ubuntu manager IP. Apply these commands on the router itself; the dashboard does not change router configuration:

    set service snmp community <your-community> authorization ro
    set service snmp community <your-community> client 172.19.11.110
    commit

Then open http://172.19.11.110/ from a trusted management-network client. Allow UDP/161 from 172.19.11.110 to the VyOS routers, and allow TCP/80 to the Ubuntu host only from trusted management clients. This app has no login. SNMPv2c communities travel unencrypted on the network; prefer SNMPv3 where possible and keep the management network restricted.

Service logs: sudo journalctl -u vyos-manager -f. Data: /var/lib/vyos-manager/nodes.db. Community config: /etc/vyos-manager/snmp.env (root-only).
