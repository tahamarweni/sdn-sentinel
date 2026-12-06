#!/usr/bin/env bash
# AWS preflight for VM2 (run on VM2 with sudo).
#   --listen: brings up a test VXLAN interface for 30 s for preflight_aws_vm1.sh --tunnel
set -u
source /etc/sdn-sentinel/cloud.env
ok=0; ko=0
check() { if eval "$2" >/dev/null 2>&1; then echo "[OK]   $1"; ok=$((ok+1)); else echo "[FAIL] $1"; ko=$((ko+1)); fi; }

if [[ "${1:-}" == "--listen" ]]; then
  ip link add pf-vx type vxlan id 4242 local "$VM2_MGMT_IP" remote "$VM1_MGMT_IP" dstport 4789 nolearning
  ip addr add 198.18.42.2/30 dev pf-vx; ip link set pf-vx up
  echo "Test VXLAN interface up for 30 s..."; sleep 30; ip link del pf-vx; exit 0
fi

TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
md() { curl -s -H "X-aws-ec2-metadata-token: $TOKEN" "http://169.254.169.254/latest/meta-data/$1"; }
echo "Instance $(md instance-id) $(md instance-type) AZ=$(md placement/availability-zone) kernel=$(uname -r)"
echo "CPU=$(nproc) RAM=$(free -g | awk '/Mem:/{print $2}')G free_disk=$(df -h / | awk 'NR==2{print $4}')"

check "cloud-init bootstrap finished"   "test -f /var/lib/sdn-sentinel/bootstrap.done"
check "suricata installed"              "command -v suricata"
check "suricata NOT started by default"  "! systemctl is-active --quiet suricata"
check "python3 >= 3.10"                "python3 -c 'import sys; assert sys.version_info >= (3,10)'"
check "uv installed"                    "test -x /home/ubuntu/.local/bin/uv"
check "sqlite3"                        "command -v sqlite3"
check "Amazon Time Sync (chrony)"      "chronyc sources | grep -q 169.254.169.123"
check "ping VM1 $VM1_MGMT_IP"          "ping -c2 -W2 $VM1_MGMT_IP"
check "8502 not exposed beyond loopback"  "! ss -ltn | awk '{print \$4}' | grep -E ':8502$' | grep -vq '^127.0.0.1'"
check "SSM agent running"                "systemctl is-active --quiet snap.amazon-ssm-agent.amazon-ssm-agent"
echo "Suricata : $(suricata -V 2>/dev/null)"
echo "Result: $ok OK, $ko FAIL"; exit $(( ko > 0 ))
