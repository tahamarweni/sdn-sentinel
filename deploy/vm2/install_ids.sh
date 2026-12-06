#!/usr/bin/env bash
# VM2: passive collection + IDS + collector. Idempotent; called by deploy.sh
# after the release switch. Usage: install_ids.sh <release dir>
set -euo pipefail
REL=$1
CUR=/opt/sdn-sentinel/current
PY=$CUR/.venv/bin/python
export SENTINEL_CONFIG_DIR=$CUR/config

install -d -o root -g sentinel -m 2750 /var/log/sentinel /var/log/sentinel/suricata
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel/db
install -d -m 0755 /etc/sdn-sentinel/suricata
install -m 0644 "$REL/config/suricata/sentinel.rules" /etc/sdn-sentinel/suricata/sentinel.rules
install -m 0644 "$REL/deploy/logrotate/sentinel-suricata" /etc/logrotate.d/sentinel-suricata

# One sensor instance only (spec 6.1): the distribution unit must never run.
systemctl disable --now -q suricata.service 2>/dev/null || true

# ET Open: first download now, then the daily timer.
if [ ! -s /var/lib/suricata/rules/suricata.rules ]; then
  suricata-update -q --no-test --no-reload || echo "warning: ET Open download failed; lab rules only"
fi
ET=""; [ -s /var/lib/suricata/rules/suricata.rules ] && ET=--et-open

$PY -m sentinel.collector.suricata_conf render /etc/sdn-sentinel/suricata/suricata.yaml.new $ET
$PY -m sentinel.collector.sensors setup
changed=1
if [ -f /etc/sdn-sentinel/suricata/suricata.yaml ] && cmp -s /etc/sdn-sentinel/suricata/suricata.yaml.new /etc/sdn-sentinel/suricata/suricata.yaml; then
  changed=0
fi
if [ $changed = 1 ]; then
  echo "validating Suricata configuration (rule load can take a minute)"
  suricata -T -c /etc/sdn-sentinel/suricata/suricata.yaml.new \
    || { echo "Suricata rejected the new configuration; keeping the previous one"; exit 1; }
  mv /etc/sdn-sentinel/suricata/suricata.yaml.new /etc/sdn-sentinel/suricata/suricata.yaml
else
  rm -f /etc/sdn-sentinel/suricata/suricata.yaml.new
fi

for u in sentinel-sensors.service sentinel-suricata.service sentinel-collector.service sentinel-detector.service sentinel-rules.service sentinel-rules.timer; do
  install -m 0644 "$REL/deploy/systemd/$u" /etc/systemd/system/
done
systemctl daemon-reload
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel/dataset /var/lib/sentinel/models
systemctl enable -q sentinel-sensors sentinel-suricata sentinel-collector sentinel-detector sentinel-rules.timer
systemctl restart sentinel-sensors
if [ $changed = 1 ] || ! systemctl is-active -q sentinel-suricata; then
  systemctl restart sentinel-suricata
else
  systemctl reload sentinel-suricata   # rules may have changed: live reload
fi
systemctl restart sentinel-collector sentinel-detector
systemctl start sentinel-rules.timer
for i in $(seq 1 120); do
  [ -s /var/log/sentinel/suricata/eve.json ] && grep -q '"event_type":"stats"' /var/log/sentinel/suricata/eve.json && break
  sleep 2
done
grep -q '"event_type":"stats"' /var/log/sentinel/suricata/eve.json \
  && echo "suricata running: $(grep -c '^alert' /etc/sdn-sentinel/suricata/sentinel.rules) lab rules, ET Open: ${ET:-no}" \
  || { journalctl -u sentinel-suricata -n 40 --no-pager; tail -20 /var/log/sentinel/suricata/suricata.log; exit 1; }
systemctl is-active -q sentinel-collector && echo "collector running" || { journalctl -u sentinel-collector -n 40 --no-pager; exit 1; }
sleep 8
systemctl is-active -q sentinel-detector && echo "detector running" || { journalctl -u sentinel-detector -n 40 --no-pager; exit 1; }
