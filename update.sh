#!/usr/bin/env bash
set -Eeuo pipefail
REPO='suginrajb/vyos-fleet-manager'
PUBLIC_KEY='/etc/vyos-manager/update-public.pem'
STATUS='/var/lib/vyos-manager/update-status.json'
ARCHIVE='vyos-fleet-manager-ubuntu.tar.gz'
BACKUP_ROOT='/var/backups/vyos-manager-updates'
[[ "${1:-}" == '--worker' && "$#" -eq 1 ]] || { echo 'Worker mode required.' >&2; exit 2; }
TMP="$(mktemp -d)"
BACKUP=''
ROLLBACK=0
write_status(){ local state="$1" tag="$2" message="$3"; python3 - "$STATUS" "$state" "$tag" "$message" <<'PY'
import json,os,sys,tempfile,time
path,state,tag,message=sys.argv[1:]
os.makedirs(os.path.dirname(path),exist_ok=True)
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(path),prefix='.update-status-')
with os.fdopen(fd,'w') as f: json.dump({'state':state,'tag':tag,'message':message,'updated_at':int(time.time())},f)
os.chmod(tmp,0o640)
try:os.chown(tmp,0,__import__('grp').getgrnam('vyos-manager').gr_gid)
except Exception:pass
os.replace(tmp,path)
PY
}
rollback(){ rc=$?; trap - ERR; if [[ "$ROLLBACK" == 1 && -n "$BACKUP" && -d "$BACKUP/app" ]]; then systemctl stop vyos-manager.service || true; cp -a "$BACKUP/app/." /opt/vyos-manager/; if [[ -f "$BACKUP/vyos-manager.service" ]]; then cp -a "$BACKUP/vyos-manager.service" /etc/systemd/system/vyos-manager.service; fi; if [[ -f "$BACKUP/nodes.db" ]]; then rm -f /var/lib/vyos-manager/nodes.db-wal /var/lib/vyos-manager/nodes.db-shm; install -o vyos-manager -g vyos-manager -m 0600 "$BACKUP/nodes.db" /var/lib/vyos-manager/nodes.db; fi; systemctl daemon-reload || true; systemctl restart vyos-manager.service || true; fi; write_status failed "" "Update failed; the previous app files and database were restored. Check system logs." || true; rm -rf "$TMP" || true; exit "$rc"; }
trap rollback ERR
if [[ "$(id -u)" -ne 0 ]]; then echo 'Must run as root.' >&2; exit 1; fi
if [[ ! -s "$PUBLIC_KEY" ]]; then rm -f /var/lib/vyos-manager/update-request; write_status unavailable '' 'Install the trusted release verification public key first.'; rm -rf "$TMP"; exit 2; fi
command -v curl >/dev/null; command -v openssl >/dev/null; command -v sha256sum >/dev/null
mkdir -p "$BACKUP_ROOT"
write_status running '' 'Fetching and verifying the latest signed release.'
rm -f /var/lib/vyos-manager/update-request
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' -H 'User-Agent: VyOS-Fleet-Manager' "https://api.github.com/repos/$REPO/releases/latest" -o "$TMP/release.json"
mapfile -t ASSETS < <(python3 - "$TMP/release.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); wanted={'vyos-fleet-manager-ubuntu.tar.gz','SHA256SUMS','SHA256SUMS.sig'}
if r.get('draft') or r.get('prerelease'): raise SystemExit('Latest release must be published and stable.')
print(r.get('tag_name',''))
a={x.get('name'):x.get('browser_download_url','') for x in r.get('assets',[])}
for n in ('vyos-fleet-manager-ubuntu.tar.gz','SHA256SUMS','SHA256SUMS.sig'):
 u=a.get(n,'')
 if not u.startswith('https://github.com/suginrajb/vyos-fleet-manager/releases/download/'): raise SystemExit('Required signed release assets are missing or have an unexpected URL.')
 print(u)
PY
)
TAG="${ASSETS[0]}"
ARCHIVE_URL="${ASSETS[1]}"
SUMS_URL="${ASSETS[2]}"
SIG_URL="${ASSETS[3]}"
[[ "$TAG" =~ ^v[0-9A-Za-z._-]{1,80}$ ]]
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$ARCHIVE_URL" -o "$TMP/$ARCHIVE"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$SUMS_URL" -o "$TMP/SHA256SUMS"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$SIG_URL" -o "$TMP/SHA256SUMS.sig"
grep -Eq '^[0-9a-f]{64}  vyos-fleet-manager-ubuntu[.]tar[.]gz$' "$TMP/SHA256SUMS"
[[ "$(wc -l < "$TMP/SHA256SUMS")" -eq 1 ]]
openssl dgst -sha256 -verify "$PUBLIC_KEY" -signature "$TMP/SHA256SUMS.sig" "$TMP/SHA256SUMS"
(cd "$TMP" && sha256sum -c SHA256SUMS)
python3 - "$TMP/$ARCHIVE" <<'PY'
import sys,tarfile
allowed={'install.sh','update.sh','app.py','ui.html','login.html','admin.html','README.md'}
with tarfile.open(sys.argv[1],'r:gz') as t:
 names=t.getnames()
 if set(names)!=allowed or any(n.startswith('/') or '..' in n.split('/') for n in names):raise SystemExit('Release archive contains unexpected files.')
PY
mkdir -p "$TMP/unpacked"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP/unpacked"
[[ -f "$TMP/unpacked/install.sh" ]]
BACKUP="$(mktemp -d "$BACKUP_ROOT/backup.XXXXXX")"
cp -a /opt/vyos-manager "$BACKUP/app"
cp -a /etc/systemd/system/vyos-manager.service "$BACKUP/vyos-manager.service"
if [[ -f /var/lib/vyos-manager/nodes.db ]]; then python3 - /var/lib/vyos-manager/nodes.db "$BACKUP/nodes.db" <<'PY'
import sqlite3,sys
src=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True);dst=sqlite3.connect(sys.argv[2]);src.backup(dst);dst.close();src.close()
PY
fi
ROLLBACK=1
(cd "$TMP/unpacked" && bash ./install.sh)
ROLLBACK=0
write_status success "$TAG" "Installed verified release $TAG. Rollback backup: $BACKUP"
rm -rf "$TMP"
echo "Installed verified release $TAG"
