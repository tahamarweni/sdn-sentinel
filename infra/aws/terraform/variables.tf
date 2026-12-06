variable "region" {
  description = "AWS region (eu-north-1 = Stockholm, the only region this account allows). Check that the eligible instance types are offered there."
  type        = string
  default     = "eu-north-1"
}

variable "availability_zone" {
  description = "Forced AZ; empty = first AZ offering both instance types."
  type        = string
  default     = ""
}

# The specification's management addressing plan (VirtualBox host-only) is
# reproduced as-is in the VPC: no management IP to change in config/lab.yaml.
variable "vpc_cidr" {
  type    = string
  default = "192.168.56.0/24"
}

variable "private_subnet_cidr" {
  description = "Private subnet for both lab servers (must contain vm1/vm2 IPs)."
  type        = string
  default     = "192.168.56.0/25"
}

variable "public_subnet_cidr" {
  description = "Public subnet holding only the NAT gateway."
  type        = string
  default     = "192.168.56.128/26"
}

variable "edge_mode" {
  description = "Public entry point: 'proxy' = DMZ reverse-proxy instance (Caddy + Let's Encrypt), 'cloudfront' = CloudFront + WAF + VPC origin (requires a CloudFront-verified account)."
  type        = string
  default     = "proxy"
  validation {
    condition     = contains(["proxy", "cloudfront"], var.edge_mode)
    error_message = "edge_mode must be 'proxy' or 'cloudfront'."
  }
}

variable "edge_instance_type" {
  description = "DMZ reverse-proxy instance type (proxy mode)."
  type        = string
  default     = "t3.micro"
}

variable "public_hostname" {
  description = "Optional custom hostname (DNS A record -> edge EIP). Empty = <eip-with-dashes>.sslip.io."
  type        = string
  default     = ""
}

variable "acme_email" {
  description = "Optional e-mail for Let's Encrypt expiry notices."
  type        = string
  default     = ""
}

variable "enable_waf" {
  description = "Attach an AWS WAF web ACL (managed rules + rate limit) to CloudFront (cloudfront mode only)."
  type        = bool
  default     = true
}

variable "edge_origin_port" {
  description = "Port of the auth proxy (oauth2-proxy) on VM2 that CloudFront reaches through the VPC origin."
  type        = number
  default     = 8080
}

variable "session_hours" {
  description = "Lifetime of a logged-in session."
  type        = number
  default     = 8
}

variable "vm1_private_ip" {
  type    = string
  default = "192.168.56.10"
}

variable "vm2_private_ip" {
  type    = string
  default = "192.168.56.20"
}

# "Free tier" eligible types for accounts created after 2025-07-15:
# t3.micro, t3.small, t4g.micro, t4g.small, c7i-flex.large, m7i-flex.large.
# Check with: aws ec2 describe-instance-types --filters Name=free-tier-eligible,Values=true
variable "vm1_instance_type" {
  description = "VM1 sdn-network (Mininet + 7 OVS + r1). m7i-flex.large = 2 vCPU / 8 GiB."
  type        = string
  default     = "m7i-flex.large"
}

variable "vm2_instance_type" {
  description = "VM2 sdn-security (OS-Ken, Suricata, ML, SQLite, Streamlit)."
  type        = string
  default     = "m7i-flex.large"
}

variable "vm1_volume_gb" {
  type    = number
  default = 16
}

variable "vm2_volume_gb" {
  type    = number
  default = 24
}

variable "ssh_public_key" {
  description = "Optional SSH public key. SSH runs ONLY inside an SSM tunnel: port 22 is never opened."
  type        = string
  default     = ""
}

variable "lab_agent_port" {
  description = "TCP port of a labctl agent on VM1, reachable only from VM2 (Resilience Lab tab). 0 = disabled."
  type        = number
  default     = 8700
}

variable "budget_limit_usd" {
  type    = number
  default = 25
}

variable "budget_email" {
  description = "Email address that receives budget alerts. Empty = no budget created."
  type        = string
  default     = ""
}

variable "auto_stop_enabled" {
  description = "Daily automatic stop of both instances (saves credits)."
  type        = bool
  default     = false
}

variable "auto_stop_cron" {
  type    = string
  default = "cron(0 23 * * ? *)"
}

variable "auto_stop_timezone" {
  type    = string
  default = "Africa/Tunis"
}

variable "artifacts_force_destroy" {
  description = "Allow terraform destroy to empty the reports/backups bucket."
  type        = bool
  default     = false
}
