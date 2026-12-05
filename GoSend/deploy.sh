# deploy.sh  install gosend serve as a systemd service on a Debian/Ubuntu box.
#sudo ./deploy.sh mail.example.com
# Does: build, install binary, create the gosend user, write the unit, enable
# and start it, open 25/587 in ufw when ufw is active.


set -euo pipefail

DOMAIN="${1:-}"
[ -n "$DOMAIN" ] || { echo "usage: sudo $0 mail.example.com" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

SRC="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/gosend
STATE=/var/lib/gosend
UNIT=/etc/systemd/system/gosend.service
CERT=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
KEY=/etc/letsencrypt/live/$DOMAIN/privkey.pem

echo "[*] building"
cd "$SRC"
go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$BIN" .

echo "[*] user + state"
id -u gosend >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gosend
install -d -o gosend -g gosend -m 0700 "$STATE" "$STATE/spool" "$STATE/spool/failed"

TLS_ARGS=""
if [ -f "$CERT" ] && [ -f "$KEY" ]; then
  TLS_ARGS="-tls-cert $CERT -tls-key $KEY"
  echo "[*] STARTTLS: $CERT"
else
  echo "[!] no cert at $CERT — starting without STARTTLS; run certbot then re-run"
fi

echo "[*] unit"
cat > "$UNIT" <<EOF
[Unit]
Description=gosend submission SMTP
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN serve -addr 0.0.0.0:25 -hostname $DOMAIN \\
  -spool $STATE/spool -workers 4 -max-attempts 5 $TLS_ARGS
StateDirectory=gosend
User=gosend
Group=gosend
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now gosend

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "[*] ufw: allowing 25 and 587"
  ufw allow 25/tcp >/dev/null
  ufw allow 587/tcp >/dev/null
fi

echo
echo "[*] state:"
systemctl --no-pager --lines=10 status gosend || true
echo
echo "next:"
echo "  1. Oracle security list: ingress TCP 25 and 587 from 0.0.0.0/0"
echo "  2. Support ticket: unblock outbound SMTP 25 on this tenancy (SERVER.md §4)"
echo "  3. Support ticket: PTR for this public IP -> $DOMAIN"
echo "  4. DNS: $DOMAIN A <ip> ; example.com MX 10 $DOMAIN ; v=spf1 mx -all ; _dmarc p=none"
echo "  5. verify: swaks --to you@gmail.com --from test@example.com --server 127.0.0.1:25"
