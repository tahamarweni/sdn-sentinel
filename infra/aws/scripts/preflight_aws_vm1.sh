#!/usr/bin/env bash
# AWS preflight for VM1 (run on VM1 with sudo). Does not replace the project's
# scripts/doctor_vm1.sh: it only checks that the EC2 instance can host Mininet/OVS.
set -u
source /etc/sdn-sentinel/cloud.env
ok=0; ko=0
check() { if eval "$2" >/dev/null 2>&1; then echo "[OK]   $1"; ok=$((ok+1)); else echo "[FAIL] $1"; ko=$((ko+1)); fi; }

TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
md() { curl -s -H "X-aws-ec2-metadata-token: $TOKEN" "http://169.254.169.254/latest/meta-data/$1"; }
echo "Instance $(md instance-id) $(md instance-type) AZ=$(md placement/availability-zone) kernel=$(uname -r)"
echo "CPU=$(nproc) RAM=$(free -g | awk '/Mem:/{print $2}')G free_disk=$(df -h / | awk 'NR==2{print $4}')"

check "cloud-init bootstrap finished"         "test -f /var/lib/sdn-sentinel/bootstrap.done"
for m in openvswitch 8021q vxlan ip_gre; do check "kernel module $m" "lsmod | grep -qw $m"; done
check "ovs-vswitchd running"                   "ovs-vsctl show"
check "mininet installed"                     "command -v mn"
check "nftables / iperf3 / tcpdump / nmap"   "command -v nft && command -v iperf3 && command -v tcpdump && command -v nmap"
check "host ip_forward disabled"            "test \$(sysctl -n net.ipv4.ip_forward) = 0"
check "Amazon Time Sync (chrony)"            "chronyc sources | grep -q 169.254.169.123"
check "ping VM2 $VM2_MGMT_IP"                "ping -c2 -W2 $VM2_MGMT_IP"
check "Mininet smoke test (ovsbr, no controller)" "mn --switch ovsbr --controller none --test pingall"
mn -c >/dev/null 2>&1
if nc -z -w2 "$VM2_MGMT_IP" 6653; then echo "[OK]   OpenFlow controller reachable"; else echo "[INFO] 6653 closed (normal if OS-Ken is not started yet)"; fi

# End-to-end VXLAN test (VM2 must run preflight_aws_vm2.sh --listen in parallel).
if [[ "${1:-}" == "--tunnel" ]]; then
  ip link add pf-vx type vxlan id 4242 local "$VM1_MGMT_IP" remote "$VM2_MGMT_IP" dstport 4789 nolearning 2>/dev/null
  ip addr add 198.18.42.1/30 dev pf-vx 2>/dev/null; ip link set pf-vx up
  check "VXLAN VM1->VM2 (198.18.42.2)" "ping -c3 -W2 198.18.42.2"
  ip link del pf-vx
fi
echo "Result: $ok OK, $ko FAIL"; exit $(( ko > 0 ))
