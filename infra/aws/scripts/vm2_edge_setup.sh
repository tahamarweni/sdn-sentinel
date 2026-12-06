#!/usr/bin/env bash
# Installs and (re)configures the authenticating reverse proxy on VM2.
# Idempotent. Run as root on VM2 (e.g. ./remote.sh vm2 -f vm2_edge_setup.sh).
#
#   CloudFront ──▶ :8080 oauth2-proxy (Cognito OIDC) ──▶ 127.0.0.1:8502 SOC app
#
# Secrets are read from SSM Parameter Store at every service start
# (/sdn-sentinel/oauth2/*); nothing sensitive is stored in the repository.
set -euo pipefail

OAUTH2_PROXY_VERSION="${OAUTH2_PROXY_VERSION:-v7.8.1}"
source /etc/sdn-sentinel/cloud.env

# ---------------------------------------------------------------- binary
if ! /usr/local/bin/oauth2-proxy --version 2>/dev/null | grep -q "${OAUTH2_PROXY_VERSION#v}"; then
  tmp=$(mktemp -d)
  base="https://github.com/oauth2-proxy/oauth2-proxy/releases/download/${OAUTH2_PROXY_VERSION}"
  tarball="oauth2-proxy-${OAUTH2_PROXY_VERSION}.linux-amd64.tar.gz"
  curl -fsSL -o "$tmp/$tarball" "$base/$tarball"
  if curl -fsSL -o "$tmp/sum.txt" "$base/$tarball-sha256sum.txt"; then
    expected=$(awk '{print $1}' "$tmp/sum.txt")
    actual=$(sha256sum "$tmp/$tarball" | awk '{print $1}')
    [[ "$expected" == "$actual" ]] || { echo "Checksum mismatch for $tarball" >&2; exit 1; }
    echo "checksum verified ($actual)"
  else
    echo "WARN: no published checksum found for $tarball" >&2
  fi
  tar -xzf "$tmp/$tarball" -C "$tmp"
  install -m 0755 "$tmp/oauth2-proxy-${OAUTH2_PROXY_VERSION}.linux-amd64/oauth2-proxy" /usr/local/bin/oauth2-proxy
  rm -rf "$tmp"
fi
/usr/local/bin/oauth2-proxy --version

# ---------------------------------------------------------------- user and dirs
id oauth2-proxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin oauth2-proxy
install -d -m 0750 -o root -g oauth2-proxy /etc/oauth2-proxy
install -d -m 0700 -o oauth2-proxy -g oauth2-proxy /run/oauth2-proxy || true

# ---------------------------------------------------------------- config renderer (runs at each start)
cat >/usr/local/sbin/oauth2-proxy-render <<'EOF'
#!/usr/bin/env bash
# Renders /run/oauth2-proxy/{oauth2-proxy.cfg,env} from SSM Parameter Store.
set -euo pipefail
source /etc/sdn-sentinel/cloud.env
p() { aws ssm get-parameter --region "$AWS_REGION" --name "/sdn-sentinel/$1" --with-decryption --query Parameter.Value --output text; }
PUBLIC_URL=$(p edge/public_url)
ISSUER=$(p oauth2/issuer_url)
CLIENT_ID=$(p oauth2/client_id)
LOGOUT_URL=$(p oauth2/logout_url)
COGNITO_HOST=$(echo "$LOGOUT_URL" | sed -E 's#https://([^/]+)/.*#\1#')
umask 077
cat >/run/oauth2-proxy/env <<ENV
OAUTH2_PROXY_CLIENT_SECRET=$(p oauth2/client_secret)
OAUTH2_PROXY_COOKIE_SECRET=$(p oauth2/cookie_secret)
ENV
cat >/run/oauth2-proxy/oauth2-proxy.cfg <<CFG
http_address          = "0.0.0.0:8080"
reverse_proxy         = true
real_client_ip_header = "X-Forwarded-For"
provider              = "oidc"
provider_display_name = "SDN Sentinel"
oidc_issuer_url       = "$ISSUER"
client_id             = "$CLIENT_ID"
redirect_url          = "$PUBLIC_URL/oauth2/callback"
scope                 = "openid email profile"
oidc_groups_claim     = "cognito:groups"
email_domains         = ["*"]
upstreams             = ["http://127.0.0.1:8502/"]
pass_user_headers     = true
set_xauthrequest      = true
skip_provider_button  = true
whitelist_domains     = ["$COGNITO_HOST"]
skip_auth_routes      = ["GET=^/signed-out\$", "GET=^/healthz\$", "GET=^/favicon[.](svg|ico)\$"]
api_routes            = ["^/api/"]
cookie_csrf_per_request = true
cookie_csrf_expire    = "15m"
cookie_name           = "__Host-sdn_sentinel"
cookie_secure         = true
cookie_httponly       = true
cookie_samesite       = "lax"
cookie_expire         = "8h"
cookie_refresh        = "50m"
silence_ping_logging  = true
request_logging       = true
CFG
chown -R oauth2-proxy:oauth2-proxy /run/oauth2-proxy
EOF
chmod 0755 /usr/local/sbin/oauth2-proxy-render

# ---------------------------------------------------------------- systemd unit (hardened)
cat >/etc/systemd/system/oauth2-proxy.service <<'EOF'
[Unit]
Description=SDN Sentinel edge authentication proxy (Cognito OIDC)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=oauth2-proxy
RuntimeDirectoryMode=0700
ExecStartPre=+/usr/local/sbin/oauth2-proxy-render
EnvironmentFile=-/run/oauth2-proxy/env
ExecStart=/usr/local/bin/oauth2-proxy --config=/run/oauth2-proxy/oauth2-proxy.cfg
User=oauth2-proxy
Group=oauth2-proxy
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable oauth2-proxy >/dev/null
systemctl restart oauth2-proxy
sleep 3
systemctl is-active oauth2-proxy
curl -fsS -o /dev/null -w "local /ping -> %{http_code}\n" http://127.0.0.1:8080/ping
