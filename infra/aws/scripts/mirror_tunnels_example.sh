#!/usr/bin/env bash
# Reference EXAMPLE (to port, parameterised by config/lab.yaml, into
# vm1/configure_mirroring.py and scripts/start_vm2.sh). Idempotent.
#   VM1 : sudo ./mirror_tunnels_example.sh vm1 s0 100
#   VM2 : sudo ./mirror_tunnels_example.sh vm2 s0 100
# Keys: s0=100, s6=106 (one dedicated VM2 interface per captured switch).
set -euo pipefail
source /etc/sdn-sentinel/cloud.env
role=$1; sw=$2; key=$3; port="mir-$sw"

if [[ $role == vm1 ]]; then
  ovs-vsctl --if-exists del-port "$sw" "$port"
  ovs-vsctl -- --if-exists clear bridge "$sw" mirrors
  # VXLAN tunnel port (UDP 4789); replace type=vxlan with type=gre for the GRE alternative.
  ovs-vsctl add-port "$sw" "$port" -- set interface "$port" type=vxlan \
      options:remote_ip="$VM2_MGMT_IP" options:key="$key"
  # Mirror: every frame of $sw is copied to the tunnel.
  # The controller MUST exclude this port (role=mirror in port_map.json) from all forwarding.
  ovs-vsctl -- --id=@p get port "$port" \
            -- --id=@m create mirror name="m-$sw" select-all=true output-port=@p \
            -- set bridge "$sw" mirrors=@m
  ovs-vsctl list mirror "m-$sw" | grep -E 'name|output_port'
else
  ip link del "$port" 2>/dev/null || true
  ip link add "$port" type vxlan id "$key" local "$VM2_MGMT_IP" remote "$VM1_MGMT_IP" dstport 4789 nolearning
  # GRE alternative: ip link add "$port" type gretap local $VM2_MGMT_IP remote $VM1_MGMT_IP key $key
  ip link set "$port" up
  ethtool -K "$port" gro off lro off 2>/dev/null || true   # Suricata: no NIC reassembly
  echo "Interface $port ready: suricata --af-packet=$port (or suricata.yaml af-packet)"
  echo "Check: sudo tcpdump -ni $port -c 10"
fi
