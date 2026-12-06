#!/usr/bin/env bash
# Run a bash command on vm1, vm2 or edge through SSM Run Command (no plugin, no SSH)
# and print its stdout/stderr. Commands run as root.
#   ./remote.sh vm1 'ovs-vsctl show'
#   ./remote.sh vm2 -f local_script.sh      # send a local script file
set -euo pipefail
TF_DIR="$(cd "$(dirname "$0")/../terraform" && pwd)"
vm=${1:?vm1|vm2|edge}; shift
if [[ ${1:-} == -f ]]; then cmd=$(cat "$2"); else cmd=$*; fi
timeout=${REMOTE_TIMEOUT:-600}
region=$(terraform -chdir="$TF_DIR" output -json ssm_shell_commands | jq -r '.vm1' | sed -E 's/.*--region ([^ ]+).*/\1/')
if [[ $vm == edge ]]; then id=$(terraform -chdir="$TF_DIR" output -raw edge_instance_id); else id=$(terraform -chdir="$TF_DIR" output -json instance_ids | jq -r ".$vm"); fi

# Always execute under bash (SSM's default shell is sh), transported as base64.
wrapped="echo $(printf '%s' "$cmd" | base64 -w0) | base64 -d | bash"
params=$(jq -n --arg c "$wrapped" --arg t "$timeout" '{commands: [$c], executionTimeout: [$t]}')
cid=$(aws ssm send-command --region "$region" --instance-ids "$id" \
  --document-name AWS-RunShellScript --parameters "$params" \
  --timeout-seconds 60 --query Command.CommandId --output text)

while :; do
  st=$(aws ssm get-command-invocation --region "$region" --command-id "$cid" --instance-id "$id" \
       --query Status --output text 2>/dev/null || echo Pending)
  case $st in Pending|InProgress|Delayed) sleep 3 ;; *) break ;; esac
done
aws ssm get-command-invocation --region "$region" --command-id "$cid" --instance-id "$id" \
  --query '[StandardOutputContent,StandardErrorContent]' --output text
[[ $st == Success ]] || { echo "[remote.sh] status=$st" >&2; exit 1; }
