# OpsGuard Production Setup Guide

This guide covers least-privilege read-only onboarding for Proxmox VE, Proxmox Backup Server (PBS), MikroTik RouterOS (v6/v7), and Zabbix 7.0.

---

## 1. Proxmox VE (Read-Only API Token)

Run on any Proxmox VE cluster node:

```bash
pveum user add opsguard@pve --comment "OpsGuard Read-Only Monitor"
pveum aclmod / -user opsguard@pve -role PVEAuditor
pveum user token add opsguard@pve monitor --privsep=1
pveum aclmod / -token 'opsguard@pve!monitor' -role PVEAuditor
```

Set `token_id: "opsguard@pve!monitor"` in `config.yaml` and place the generated secret in `.env` as `PVE_TOKEN_SECRET`.

---

## 2. Proxmox Backup Server (Read-Only Audit Token)

Run on the PBS host:

```bash
proxmox-backup-manager user create opsguard@pbs
proxmox-backup-manager acl update / Audit --auth-id opsguard@pbs
proxmox-backup-manager user generate-token opsguard@pbs monitor
proxmox-backup-manager acl update / Audit --auth-id 'opsguard@pbs!monitor'
```

Set `token_id: "opsguard@pbs!monitor"` in `config.yaml` and place the secret in `.env` as `PBS_TOKEN_SECRET`.

---

## 3. MikroTik RouterOS (Read-Only Export Account)

Omitting the `sensitive` policy ensures RouterOS redacts Wi-Fi PSKs, VPN keys, and PPPoE secrets from `/export terse`.

### RouterOS v7 (REST API over HTTPS)
```routeros
/user group add name=opsguard-ro policy=read,rest-api,!write,!policy,!test,!password,!sniff,!sensitive
/user add name=opsguard-ro group=opsguard-ro password="REPLACE_WITH_STRONG_PASSWORD" address=10.10.0.50/32
```

### RouterOS v6 or v7 (SSH Key Auth)
```routeros
/user group add name=opsguard-ro policy=ssh,read,!write,!policy,!test,!password,!sniff,!sensitive
/user add name=opsguard-ro group=opsguard-ro password="REPLACE_WITH_STRONG_PASSWORD" address=10.10.0.50/32
/user ssh-keys import public-key-file=opsguard_ed25519.pub user=opsguard-ro
```

---

## 4. Zabbix 7.0 Alert-Storm Correlation

1. In Zabbix UI, go to **Alerts -> Media types -> Import** and upload `integrations/zabbix/opsguard_mediatype.yaml`.
2. Edit the imported **OpsGuard Webhook** media type and set:
   - `opsguard_url`: `http://<opsguard-host>:8090/webhook/zabbix`
   - `opsguard_token`: matches `server.webhook_secret` in `config.yaml`
3. Tag Zabbix hosts with `site` (and optionally `parent` and `role`: `gateway`, `switch`, `hypervisor`, `workload`), or define the topology graph in `config.yaml`.
4. Add an Action sending PROBLEM and RECOVERY events to the OpsGuard media type.

---

## 5. Recommended Host Hygiene

- Bind OpsGuard to `127.0.0.1:8090` behind a reverse proxy (Caddy/Nginx/Traefik) with TLS if accessed outside the monitoring host.
- Always set `server.webhook_secret` before exposing `/webhook/zabbix` on a shared management VLAN.
- Back up `${DATA_DIR}/opsguard.sqlite3` and `${DATA_DIR}/mikrotik-configs/` (Git repository) periodically.
