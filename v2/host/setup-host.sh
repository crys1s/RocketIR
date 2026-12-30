#!/usr/bin/env bash
# Prepare the container host. Run once as root:
#   host/setup-host.sh --lab-ip 10.0.20.10 [--data /srv/rir] [--mcp-name mcp.rir.lab]
# The server's certificate lasts 397 days. Run this again in its last 60 days to renew it. The lab CA stays, so agent machines need no change.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
data=/srv/rir name=mcp.rir.lab lab_ip='' nfs=yes
while [ $# -gt 0 ]; do case $1 in
  --lab-ip) lab_ip=$2; shift 2;;
  --data) data=$2; shift 2;; --mcp-name) name=$2; shift 2;; --no-nfs) nfs=no; shift;;
  *) echo "Unknown option: $1" >&2; exit 2;; esac; done
[ -n "$lab_ip" ] || { echo "Need --lab-ip" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 2; }
uid=10001

install -d -m 755 "$data" "$data/evidence" "$data/processed" "$data/custody"
install -d -m 755 -o $uid -g $uid "$data/exports"
install -d -m 750 -o $uid -g $uid "$data/state" "$data/findings" "$data/audit" "$data/reports"
install -d -m 700 "$data/secrets"
install -d -m 750 -o root -g $uid "$data/secrets/mcp" "$data/secrets/mcp/tls"

pass() { printf '%s-Aa1' "$(openssl rand -hex 20)"; }
if [ ! -f .env ]; then
  (umask 077; cat > .env <<ENV
RIR_DATA=$data
RIR_UID=$uid
RIR_LAB_IP=$lab_ip
RIR_MCP_NAME=$name
OPENSEARCH_VERSION=3.5.0
OPENSEARCH_HEAP=4g
OPENSEARCH_ADMIN_PASS=$(pass)
RIR_INGEST_PASS=$(pass)
RIR_READ_PASS=$(pass)
RIR_IMPORT_PASS=$(pass)
OLLAMA_VERSION=0.40.26
OLLAMA_CONTEXT_LENGTH=65536
ENV
  )
  echo "Wrote .env with new passwords"
fi

tls=$data/secrets/mcp/tls
if ! openssl x509 -checkend $((60 * 86400)) -noout -in "$tls/mcp.crt" >/dev/null 2>&1; then
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  [ -f "$tls/mcp.crt" ] && renewed=yes || renewed=no
  [ -f "$data/secrets/ca.key" ] || openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=RocketIR lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$data/secrets/ca.key" -out "$data/secrets/ca.crt" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/CN=$name" -keyout "$tls/mcp.key" -out "$tmp/mcp.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$name" "$lab_ip" > "$tmp/ext"
  openssl x509 -req -in "$tmp/mcp.csr" -CA "$data/secrets/ca.crt" -CAkey "$data/secrets/ca.key" -CAcreateserial \
    -days 397 -extfile "$tmp/ext" -out "$tls/mcp.crt" 2>/dev/null
  chown root:$uid "$tls/mcp.key"; chmod 640 "$tls/mcp.key"; chmod 600 "$data/secrets/ca.key"
  echo "Made a TLS certificate for $name"
  [ $renewed = no ] || echo "Now restart the server: sudo docker compose restart mcp"
fi
[ -f "$data/secrets/mcp/tokens.json" ] || echo '{}' > "$data/secrets/mcp/tokens.json"
chown root:$uid "$data/secrets/mcp/tokens.json"; chmod 640 "$data/secrets/mcp/tokens.json"

echo vm.max_map_count=262144 > /etc/sysctl.d/90-rocketir.conf
sysctl -q -p /etc/sysctl.d/90-rocketir.conf || echo "Set vm.max_map_count=262144 yourself" >&2
if [ $nfs = yes ]; then
  install -d /etc/exports.d
  touch /etc/exports.d/rocketir.exports    # case.py adds each case's folders for the machines working on it
  if command -v exportfs >/dev/null; then exportfs -ra; else echo "Install nfs-kernel-server, then run: exportfs -ra" >&2; fi
fi
echo "Host ready. Next: sudo docker compose up -d --build"
