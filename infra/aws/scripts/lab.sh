#!/usr/bin/env bash
# Local control (from your machine) of the AWS lab.
#   ./lab.sh up | down | status | shell vm1|vm2 | soc | ssh-config | push vm1|vm2
set -euo pipefail

TF_DIR="$(cd "$(dirname "$0")/../terraform" && pwd)"
REPO_ROOT="$(cd "$TF_DIR/../../.." && pwd)"

tf_out() { terraform -chdir="$TF_DIR" output -raw "$1"; }
region() { terraform -chdir="$TF_DIR" output -json ssm_shell_commands | jq -r '.vm1' | sed -E 's/.*--region ([^ ]+).*/\1/'; }
ids()    { terraform -chdir="$TF_DIR" output -json instance_ids | jq -r '.vm1, .vm2'; }
id_of()  { terraform -chdir="$TF_DIR" output -json instance_ids | jq -r ".$1"; }

need() { command -v "$1" >/dev/null || { echo "Missing: $1" >&2; exit 1; }; }
need aws; need terraform; need jq

case "${1:-}" in
  up)
    aws ec2 start-instances --region "$(region)" --instance-ids $(ids) >/dev/null
    aws ec2 wait instance-running --region "$(region)" --instance-ids $(ids)
    echo "Instances started. Wait ~1 min for SSM registration."
    echo "Reminder: Mininet is not persistent -> rerun start_vm2.sh then start_vm1.sh."
    ;;
  down)
    aws ec2 stop-instances --region "$(region)" --instance-ids $(ids) >/dev/null
    echo "Stop requested (compute no longer billed; EBS disks are still billed)."
    ;;
  status)
    aws ec2 describe-instances --region "$(region)" --instance-ids $(ids) \
      --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,State:State.Name,Type:InstanceType,PrivateIP:PrivateIpAddress}' \
      --output table
    aws ssm describe-instance-information --region "$(region)" \
      --query 'InstanceInformationList[].{Id:InstanceId,Ping:PingStatus,Agent:AgentVersion}' --output table
    ;;
  shell)
    need session-manager-plugin
    aws ssm start-session --region "$(region)" --target "$(id_of "${2:?vm1|vm2}")"
    ;;
  soc)
    need session-manager-plugin
    echo "SOC -> http://127.0.0.1:8502  (Ctrl+C to close the tunnel)"
    aws ssm start-session --region "$(region)" --target "$(id_of vm2)" \
      --document-name AWS-StartPortForwardingSession \
      --parameters portNumber=8502,localPortNumber=8502
    ;;
  ssh-config)
    tf_out ssh_config
    ;;
  push)
    # Requires ssh_public_key + the ssh-config block in ~/.ssh/config.
    target="sdn-${2:?vm1|vm2}"
    rsync -az --delete \
      --exclude '.git/' --exclude 'runtime/' --exclude 'infra/aws/terraform/.terraform*' \
      --exclude '*.tfstate*' --exclude 'terraform.tfvars' --exclude '.venv/' \
      "$REPO_ROOT/" "$target:enterprise-sdn-sentinel/"
    echo "Code synced to $target:~/enterprise-sdn-sentinel"
    ;;
  *)
    sed -n '2,3p' "$0"; exit 1 ;;
esac
