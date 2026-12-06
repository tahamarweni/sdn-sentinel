#!/usr/bin/env bash
# Release the platform to both VMs.
#   ./deploy.sh            build web, package, upload to S3, install on VM2 then VM1, health-check
#   ./deploy.sh rollback   switch both VMs back to their previous release
#
# Environment:
#   SKIP_WEB=1     reuse the web build of the current release
#   ONLY=vm1|vm2   install on one VM only
#
# VM2 (security):  SOC API + web app (sentinel-api), OpenFlow controller (sentinel-controller),
#                  capture interfaces + Suricata + collector (deploy/vm2/install_ids.sh)
# VM1 (network):   Mininet fabric + lab agent (sentinel-lab)
#
# Releases live in /opt/sdn-sentinel/releases/<id>; /opt/sdn-sentinel/current is an
# atomic symlink. The last 5 releases are kept for rollback.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
TF_DIR="$ROOT/infra/aws/terraform"
BUCKET=$(terraform -chdir="$TF_DIR" output -raw artifacts_bucket)
ONLY=${ONLY:-}

services() { [[ $1 == vm2 ]] && echo "sentinel-controller sentinel-api sentinel-collector sentinel-detector" || echo "sentinel-lab"; }
want() { [[ -z $ONLY || $ONLY == "$1" ]]; }

if [[ "${1:-}" == "rollback" ]]; then
  for vm in vm2 vm1; do
    want $vm || continue
    "$HERE/remote.sh" $vm "set -e; cd /opt/sdn-sentinel/releases
      prev=\$(ls -1t | sed -n 2p); [ -n \"\$prev\" ] || { echo 'no previous release'; exit 1; }
      ln -sfn \"/opt/sdn-sentinel/releases/\$prev\" /opt/sdn-sentinel/current.new
      mv -T /opt/sdn-sentinel/current.new /opt/sdn-sentinel/current
      systemctl restart $(services $vm); echo \"$vm rolled back to \$prev\""
  done
  exit 0
fi

release="$(date -u +%Y%m%dT%H%M%SZ)-$(cd "$ROOT" && (git rev-parse --short HEAD 2>/dev/null || echo nogit))"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

web_build=""
if want vm2 && [[ -f "$ROOT/web/package.json" && "${SKIP_WEB:-0}" != 1 ]]; then
  echo "==> building web app on the cloud build host (VM2)"
  web_build=$("$HERE/build_web_remote.sh")
  echo "    web build $web_build"
fi

echo "==> packaging $release"
tar -czf "$work/release.tgz" -C "$ROOT" \
  --exclude='__pycache__' --exclude='*.pyc' \
  --exclude='reports/screenshots' --exclude='*.csv.gz' \
  pyproject.toml README.md src config deploy reports
sha=$(sha256sum "$work/release.tgz" | awk '{print $1}')
aws s3 cp --only-show-errors "$work/release.tgz" "s3://$BUCKET/releases/$release.tgz" \
  --metadata sha256="$sha"

# Common steps: fetch, verify, unpack. $REL and $AWS are set for the role script.
fetch="set -euo pipefail
source /etc/sdn-sentinel/cloud.env
export PATH=\$PATH:/snap/bin:/usr/local/bin
REL=/opt/sdn-sentinel/releases/$release
install -d \$REL
aws s3 cp --only-show-errors s3://$BUCKET/releases/$release.tgz /tmp/$release.tgz
echo '$sha  /tmp/$release.tgz' | sha256sum -c --quiet
tar -xzf /tmp/$release.tgz -C \$REL && rm /tmp/$release.tgz
token() { aws ssm get-parameter --region \$AWS_REGION --with-decryption --name /sdn-sentinel/lab/agent_token --query Parameter.Value --output text; }
switch_release() {
  ln -sfn \$REL /opt/sdn-sentinel/current.new && mv -T /opt/sdn-sentinel/current.new /opt/sdn-sentinel/current
  cd /opt/sdn-sentinel/releases && ls -1t | tail -n +6 | xargs -r rm -rf
}"

if want vm2; then
echo "==> installing on VM2 (controller, API, web)"
"$HERE/remote.sh" vm2 "$fetch
id sentinel >/dev/null 2>&1 || useradd --system --home /var/lib/sentinel --shell /usr/sbin/nologin sentinel
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel /var/lib/sentinel/state /var/lib/sentinel/events /var/lib/sentinel/audit /var/lib/sentinel/experiments
if [ -n '$web_build' ]; then
  install -d \$REL/web
  aws s3 cp --only-show-errors s3://$BUCKET/builds/$web_build/web-dist.tgz - | tar -xzf - -C \$REL/web
elif [ -d /opt/sdn-sentinel/current/web/dist ]; then
  cp -a /opt/sdn-sentinel/current/web \$REL/web   # keep the previous web build
fi
UV=/home/ubuntu/.local/bin/uv
\$UV venv -q --python 3.12 \$REL/.venv
\$UV pip install -q -p \$REL/.venv \"\$REL[controller,ml]\"
install -m 0644 \$REL/deploy/systemd/sentinel-api.service \$REL/deploy/systemd/sentinel-controller.service /etc/systemd/system/
LOGOUT=\$(aws ssm get-parameter --region \$AWS_REGION --name /sdn-sentinel/oauth2/logout_url --query Parameter.Value --output text)
umask 027
printf 'SENTINEL_ENVIRONMENT=production\nSENTINEL_WEB_DIST=/opt/sdn-sentinel/current/web/dist\nSENTINEL_LOGOUT_URL=/oauth2/sign_out?rd=%s\n' \"\$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=\"\"))' \"\$LOGOUT\")\" >/etc/sdn-sentinel/api.env
TOKEN=\$(token); [ \${#TOKEN} -ge 32 ] || { echo 'agent token unavailable'; exit 1; }
printf '%s\n' \"\$TOKEN\" >/etc/sdn-sentinel/lab-agent.token
chgrp sentinel /etc/sdn-sentinel/api.env /etc/sdn-sentinel/lab-agent.token
chmod 0640 /etc/sdn-sentinel/lab-agent.token
umask 022
switch_release
systemctl daemon-reload
systemctl enable -q sentinel-controller sentinel-api
systemctl restart sentinel-controller sentinel-api
for i in \$(seq 1 30); do curl -fsS http://127.0.0.1:8502/healthz >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8502/healthz && echo
for i in \$(seq 1 20); do ss -ltn | grep -q ':6653 ' && break; sleep 1; done
ss -ltn | grep ':6653 ' >/dev/null && echo 'controller listening on 6653' || { journalctl -u sentinel-controller -n 40 --no-pager; exit 1; }
bash \$REL/deploy/vm2/install_ids.sh \$REL
echo released $release on vm2"
fi

if want vm1; then
echo "==> installing on VM1 (fabric, lab agent)"
REMOTE_TIMEOUT=900 "$HERE/remote.sh" vm1 "$fetch
command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 sh >/dev/null
# System site-packages: Mininet ships as a Debian package (python3-mininet).
uv venv -q --python /usr/bin/python3 --system-site-packages \$REL/.venv
uv pip install -q -p \$REL/.venv \$REL
\$REL/.venv/bin/python -c 'import mininet.net, sentinel.lab.daemon'
install -m 0644 \$REL/deploy/systemd/sentinel-lab.service /etc/systemd/system/
TOKEN=\$(token); [ \${#TOKEN} -ge 32 ] || { echo 'agent token unavailable'; exit 1; }
install -m 0600 /dev/null /etc/sdn-sentinel/lab-agent.token
printf '%s\n' \"\$TOKEN\" >/etc/sdn-sentinel/lab-agent.token
switch_release
systemctl daemon-reload
systemctl enable -q sentinel-lab
systemctl restart sentinel-lab
for i in \$(seq 1 60); do curl -fsS http://\$VM1_MGMT_IP:8700/healthz 2>/dev/null | grep -q ok && break; sleep 1; done
curl -fsS http://\$VM1_MGMT_IP:8700/healthz && echo || { journalctl -u sentinel-lab -n 60 --no-pager; exit 1; }
echo released $release on vm1"
fi
echo "==> done: $release"
