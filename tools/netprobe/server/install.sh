#!/usr/bin/env bash
# Install the netprobe server. Run as root from this directory.
#   First server:   ./install.sh                 (generates a token and prints it)
#   Second server:  TOKEN='<same token>' ./install.sh
# Optional: PORT=9000 (default)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Please run as root"; exit 1; }
cd "$(dirname "$0")"
PORT="${PORT:-9000}"

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -q && apt-get install -y -q python3 mtr-tiny cron
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q python3 mtr cronie
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q python3 mtr cronie
fi

install -d /opt/netprobe
install -m 755 netprobe_server.py reverse_trace.sh /opt/netprobe/

if [ -n "${TOKEN:-}" ] || [ ! -f /etc/netprobe.env ]; then
  token="${TOKEN:-$(head -c 18 /dev/urandom | base64 | tr -d '/+=')}"
  (umask 077; echo "NETPROBE_TOKEN=$token" > /etc/netprobe.env)
fi

sed "s/__PORT__/$PORT/" netprobe.service > /etc/systemd/system/netprobe.service
systemctl daemon-reload
systemctl enable netprobe >/dev/null
systemctl restart netprobe

echo "0 * * * * root /opt/netprobe/reverse_trace.sh" > /etc/cron.d/netprobe
chmod 644 /etc/cron.d/netprobe

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT/udp"
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$PORT/udp" && firewall-cmd --reload
fi

sleep 1
systemctl --no-pager --lines=3 status netprobe || true
echo
echo "Installed. UDP port: $PORT"
echo "Token (use the SAME token on the other server and in both client config.json files):"
grep -o 'NETPROBE_TOKEN=.*' /etc/netprobe.env | cut -d= -f2-
echo "If your provider has a cloud firewall / security group, also allow UDP $PORT there."
