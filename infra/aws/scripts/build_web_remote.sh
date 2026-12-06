#!/usr/bin/env bash
# Builds the React web app on VM2 (fast AWS network) and returns the result via S3.
#   ./build_web_remote.sh            -> s3://<bucket>/builds/<id>/web-dist.tgz, prints the id
# Node.js is installed checksum-verified under /opt/toolchains (not on the runtime PATH).
# The generated package-lock.json is copied back so builds stay reproducible.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BUCKET=$(terraform -chdir="$ROOT/infra/aws/terraform" output -raw artifacts_bucket)
NODE_VERSION="${NODE_VERSION:-v22.23.5}"
id="$(date -u +%Y%m%dT%H%M%SZ)"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

tar -czf "$work/web-src.tgz" -C "$ROOT" --exclude='web/node_modules' --exclude='web/dist' web
aws s3 cp --only-show-errors "$work/web-src.tgz" "s3://$BUCKET/builds/$id/web-src.tgz"

"$HERE/remote.sh" vm2 "set -euo pipefail
NODE_DIR=/opt/toolchains/node-$NODE_VERSION
if [ ! -x \$NODE_DIR/bin/node ]; then
  t=\$(mktemp -d); cd \$t
  curl -fsSLO https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-x64.tar.xz
  curl -fsSLO https://nodejs.org/dist/$NODE_VERSION/SHASUMS256.txt
  grep ' node-$NODE_VERSION-linux-x64.tar.xz\$' SHASUMS256.txt | sha256sum -c --quiet
  install -d /opt/toolchains && tar -xJf node-$NODE_VERSION-linux-x64.tar.xz -C /opt/toolchains
  mv /opt/toolchains/node-$NODE_VERSION-linux-x64 \$NODE_DIR; rm -rf \$t
fi
export PATH=\$NODE_DIR/bin:\$PATH
B=/var/tmp/sentinel-build/$id; rm -rf \$B; install -d \$B; cd \$B
aws s3 cp --only-show-errors s3://$BUCKET/builds/$id/web-src.tgz src.tgz && tar -xzf src.tgz
cd web
if [ -f package-lock.json ]; then npm ci --no-audit --no-fund --loglevel=error; else npm install --no-audit --no-fund --loglevel=error; fi
npm run build 2>&1 | tail -25
tar -czf ../web-dist.tgz dist
aws s3 cp --only-show-errors ../web-dist.tgz s3://$BUCKET/builds/$id/web-dist.tgz
aws s3 cp --only-show-errors package-lock.json s3://$BUCKET/builds/$id/package-lock.json
cd / && rm -rf \$B
echo BUILD_OK node=\$(node --version)" >&2

aws s3 cp --only-show-errors "s3://$BUCKET/builds/$id/package-lock.json" "$ROOT/web/package-lock.json"
echo "$id"
