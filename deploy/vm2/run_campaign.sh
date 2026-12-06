#!/usr/bin/env bash
# Start a dataset campaign as a transient, supervised unit (VM2, as root).
#   run_campaign.sh development 1 [actor]
# Runs as the `sentinel` user; CAP_NET_RAW only for the PCAP recorders.
# Follow it with: journalctl -fu sentinel-campaign-<purpose>-<seed>
set -euo pipefail
purpose=$1 seed=$2 actor=${3:-operator}
case $purpose in development|holdout) ;; *) echo "purpose: development|holdout" >&2; exit 2;; esac
[[ $seed =~ ^[0-9]+$ ]] || { echo "seed must be an integer" >&2; exit 2; }
[[ $actor =~ ^[A-Za-z0-9._@-]{1,64}$ ]] || { echo "invalid actor" >&2; exit 2; }
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel/dataset
exec systemd-run --unit "sentinel-campaign-$purpose-$seed" --collect \
  --property User=sentinel --property Group=sentinel \
  --property AmbientCapabilities=CAP_NET_RAW --property CapabilityBoundingSet=CAP_NET_RAW \
  --property NoNewPrivileges=true \
  --setenv SENTINEL_CONFIG_DIR=/opt/sdn-sentinel/current/config \
  --working-directory /var/lib/sentinel \
  /opt/sdn-sentinel/current/.venv/bin/python -m sentinel.dataset.campaign run \
  --purpose "$purpose" --seed "$seed" --actor "$actor"
