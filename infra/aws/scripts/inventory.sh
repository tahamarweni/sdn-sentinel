#!/usr/bin/env bash
# Collect the environment inventory of both VMs into reports/environment_inventory.json
# (spec phase 0: versions, kernel, modules, services, fabric state).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
probe='set -e
v(){ command -v "$1" >/dev/null && { "$@" 2>&1 | head -1; } || echo "not installed"; }
python3 - "$(hostname)" "$(uname -r)" "$(v ovs-vsctl --version)" "$(v mn --version)" "$(v suricata -V)" "$(v python3 --version)" \
  "$(lsmod | awk "/^(openvswitch|8021q|vxlan|ip_gre|nf_conntrack) /{print \$1}" | paste -sd,)" \
  "$(systemctl is-active sentinel-lab sentinel-controller sentinel-api oauth2-proxy 2>/dev/null | paste -sd,)" \
  "$(readlink /opt/sdn-sentinel/current | xargs -r basename)" "$(chronyc tracking 2>/dev/null | awk -F": " "/Reference ID/{print \$2}")" <<"PY"
import json, sys
k = ["hostname","kernel","ovs","mininet","suricata","python","kernel_modules","services","release","time_reference"]
d = dict(zip(k, sys.argv[1:]))
d["kernel_modules"] = d["kernel_modules"].split(",")
d["services"] = dict(zip(["sentinel-lab","sentinel-controller","sentinel-api","oauth2-proxy"], d["services"].split(",")))
print(json.dumps(d))
PY'
vm1=$("$HERE/remote.sh" vm1 "$probe" | head -1)
vm2=$("$HERE/remote.sh" vm2 "$probe" | head -1)
topo=$("$HERE/remote.sh" vm2 'python3 -c "import json;d=json.load(open(\"/var/lib/sentinel/state/topology.json\"));print(json.dumps({\"switches\":{s[\"name\"]:{\"dpid\":s[\"dpid\"],\"connected\":s[\"connected\"],\"port_audit\":s[\"port_audit\"]} for s in d[\"switches\"]},\"links\":{l[\"id\"]:l[\"state\"] for l in d[\"links\"]},\"path_t1_t2\":[h[\"switch\"] for h in d[\"paths\"][\"t1->t2\"] or []]}))"' | head -1)
mkdir -p "$ROOT/reports"
jq -n --argjson vm1 "$vm1" --argjson vm2 "$vm2" --argjson fabric "$topo" \
  --arg at "$(date -u +%FT%TZ)" '{collected_at: $at, vm1: $vm1, vm2: $vm2, fabric: $fabric}' \
  >"$ROOT/reports/environment_inventory.json"
echo "wrote reports/environment_inventory.json"
