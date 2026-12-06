data "aws_caller_identity" "current" {}

data "aws_ec2_instance_type_offerings" "vm1" {
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.vm1_instance_type]
  }
}

data "aws_ec2_instance_type_offerings" "vm2" {
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.vm2_instance_type]
  }
}

# Official Canonical Ubuntu 24.04 LTS (SSM agent preinstalled).
data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

locals {
  common_azs = sort(tolist(setintersection(
    toset(data.aws_ec2_instance_type_offerings.vm1.locations),
    toset(data.aws_ec2_instance_type_offerings.vm2.locations),
  )))
  az          = var.availability_zone != "" ? var.availability_zone : local.common_azs[0]
  bucket_name = "sdn-sentinel-${data.aws_caller_identity.current.account_id}-${var.region}"
  common_env = {
    vm1_ip         = var.vm1_private_ip
    vm2_ip         = var.vm2_private_ip
    region         = var.region
    bucket         = local.bucket_name
    lab_agent_port = var.lab_agent_port
  }
}

# ---------------------------------------------------------------- Management network
resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "sdn-sentinel-mgmt" }
}

# The VPC default SG is emptied: nothing is implicitly allowed.
resource "aws_default_security_group" "lockdown" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "sdn-sentinel-igw" }
}

# Private subnet: both lab servers, NO public IP. Inbound only from CloudFront
# (VPC origin) and between the two VMs; outbound through the NAT gateway.
resource "aws_subnet" "mgmt" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.private_subnet_cidr
  availability_zone       = local.az
  map_public_ip_on_launch = false
  tags                    = { Name = "sdn-sentinel-private-${local.az}", Tier = "private" }
}

# Public subnet: holds only the NAT gateway. No instance lives here.
resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = local.az
  map_public_ip_on_launch = false
  tags                    = { Name = "sdn-sentinel-public-${local.az}", Tier = "public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "sdn-sentinel-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "sdn-sentinel-nat" }
}

resource "aws_nat_gateway" "egress" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
  tags          = { Name = "sdn-sentinel-nat" }
  depends_on    = [aws_internet_gateway.igw]
}

resource "aws_route_table" "mgmt" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.egress.id
  }
  tags = { Name = "sdn-sentinel-private" }
}

resource "aws_route_table_association" "mgmt" {
  subnet_id      = aws_subnet.mgmt.id
  route_table_id = aws_route_table.mgmt.id
}

# ---------------------------------------------------------------- Security groups
resource "aws_security_group" "vm1" {
  name        = "sdn-network-vm1"
  description = "VM1 data plane: no Internet ingress"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "sdn-network-vm1" }
}

resource "aws_security_group" "vm2" {
  name        = "sdn-security-vm2"
  description = "VM2 control plane + SOC: no Internet ingress"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "sdn-security-vm2" }
}

# OpenFlow 1.3: only VM1's OVS bridges can reach the controller.
resource "aws_vpc_security_group_ingress_rule" "openflow" {
  security_group_id            = aws_security_group.vm2.id
  referenced_security_group_id = aws_security_group.vm1.id
  ip_protocol                  = "tcp"
  from_port                    = 6653
  to_port                      = 6653
  description                  = "OpenFlow 1.3 from VM1 only"
}

# Passive collection: OVS mirror -> VM2 (VXLAN recommended, GRE alternative).
resource "aws_vpc_security_group_ingress_rule" "mirror_vxlan" {
  security_group_id            = aws_security_group.vm2.id
  referenced_security_group_id = aws_security_group.vm1.id
  ip_protocol                  = "udp"
  from_port                    = 4789
  to_port                      = 4789
  description                  = "VXLAN mirror from VM1"
}

resource "aws_vpc_security_group_ingress_rule" "mirror_gre" {
  security_group_id            = aws_security_group.vm2.id
  referenced_security_group_id = aws_security_group.vm1.id
  ip_protocol                  = "47"
  description                  = "GRE mirror from VM1"
}

resource "aws_vpc_security_group_ingress_rule" "icmp_vm1_to_vm2" {
  security_group_id            = aws_security_group.vm2.id
  referenced_security_group_id = aws_security_group.vm1.id
  ip_protocol                  = "icmp"
  from_port                    = -1
  to_port                      = -1
  description                  = "Diagnostic ping from VM1 to VM2"
}

resource "aws_vpc_security_group_ingress_rule" "icmp_vm2_to_vm1" {
  security_group_id            = aws_security_group.vm1.id
  referenced_security_group_id = aws_security_group.vm2.id
  ip_protocol                  = "icmp"
  from_port                    = -1
  to_port                      = -1
  description                  = "Diagnostic ping from VM2 to VM1"
}

resource "aws_vpc_security_group_ingress_rule" "lab_agent" {
  count                        = var.lab_agent_port > 0 ? 1 : 0
  security_group_id            = aws_security_group.vm1.id
  referenced_security_group_id = aws_security_group.vm2.id
  ip_protocol                  = "tcp"
  from_port                    = var.lab_agent_port
  to_port                      = var.lab_agent_port
  description                  = "labctl agent (gated fault injection) from VM2"
}

# Minimal egress: HTTP/HTTPS (apt, pip, SSM, S3) + intra-VPC.
# VPC DNS (.2) and Amazon Time Sync (169.254.169.123) are not filtered by SGs.
resource "aws_vpc_security_group_egress_rule" "https" {
  for_each          = { vm1 = aws_security_group.vm1.id, vm2 = aws_security_group.vm2.id }
  security_group_id = each.value
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "Outbound HTTPS (SSM, S3, pip, apt)"
}

resource "aws_vpc_security_group_egress_rule" "http" {
  for_each          = { vm1 = aws_security_group.vm1.id, vm2 = aws_security_group.vm2.id }
  security_group_id = each.value
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "Outbound HTTP (Ubuntu apt mirrors)"
}

resource "aws_vpc_security_group_egress_rule" "intra_vpc" {
  for_each          = { vm1 = aws_security_group.vm1.id, vm2 = aws_security_group.vm2.id }
  security_group_id = each.value
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "-1"
  description       = "Management traffic between VM1 and VM2"
}

# ---------------------------------------------------------------- IAM (SSM + S3)
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lab" {
  name               = "sdn-sentinel-ec2"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.lab.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "artifacts" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.artifacts.arn]
  }
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.artifacts.arn}/*"]
  }
}

data "aws_iam_policy_document" "runtime_secrets" {
  statement {
    actions   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"]
    resources = ["arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter/sdn-sentinel/*"]
  }
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "runtime_secrets" {
  name   = "read-runtime-secrets"
  role   = aws_iam_role.lab.id
  policy = data.aws_iam_policy_document.runtime_secrets.json
}

resource "aws_iam_role_policy" "artifacts" {
  name   = "artifacts-bucket"
  role   = aws_iam_role.lab.id
  policy = data.aws_iam_policy_document.artifacts.json
}

resource "aws_iam_instance_profile" "lab" {
  name = "sdn-sentinel-ec2"
  role = aws_iam_role.lab.name
}

# ---------------------------------------------------------------- S3: reports, PCAPs, backups
resource "aws_s3_bucket" "artifacts" {
  bucket        = local.bucket_name
  force_destroy = var.artifacts_force_destroy
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

# ---------------------------------------------------------------- EC2
resource "aws_key_pair" "lab" {
  count      = var.ssh_public_key != "" ? 1 : 0
  key_name   = "sdn-sentinel"
  public_key = var.ssh_public_key
}

locals {
  instances = {
    vm1 = {
      name     = "sdn-network"
      type     = var.vm1_instance_type
      ip       = var.vm1_private_ip
      sgs      = [aws_security_group.vm1.id]
      disk     = var.vm1_volume_gb
      template = "vm1-network.yaml.tftpl"
    }
    vm2 = {
      name     = "sdn-security"
      type     = var.vm2_instance_type
      ip       = var.vm2_private_ip
      sgs      = [aws_security_group.vm2.id, aws_security_group.vm2_edge.id]
      disk     = var.vm2_volume_gb
      template = "vm2-security.yaml.tftpl"
    }
  }
}

resource "aws_instance" "vm" {
  for_each = local.instances

  ami                         = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type               = each.value.type
  subnet_id                   = aws_subnet.mgmt.id
  private_ip                  = each.value.ip
  vpc_security_group_ids      = each.value.sgs
  iam_instance_profile        = aws_iam_instance_profile.lab.name
  associate_public_ip_address = false
  key_name                    = var.ssh_public_key != "" ? aws_key_pair.lab[0].key_name : null

  # Kept true: AWS drops any 10.10.x/172.16.50.x packet that would leak from
  # Mininet into the VPC by mistake (extra lab containment).
  source_dest_check = true

  user_data                   = templatefile("${path.module}/templates/${each.value.template}", merge(local.common_env, { hostname = each.value.name }))
  user_data_replace_on_change = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 required
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = each.value.disk
    encrypted             = true
    delete_on_termination = true
  }

  # t3/t4g default to "unlimited" => possible extra charges.
  dynamic "credit_specification" {
    for_each = startswith(each.value.type, "t") ? [1] : []
    content {
      cpu_credits = "standard"
    }
  }

  lifecycle {
    ignore_changes = [ami, user_data]
  }

  # cloud-init installs packages at first boot: egress must exist before launch.
  depends_on = [aws_route_table_association.mgmt, aws_nat_gateway.egress]

  tags = { Name = each.value.name, Role = each.key }
}

# ---------------------------------------------------------------- Cost guardrails
resource "aws_budgets_budget" "lab" {
  count        = var.budget_email != "" ? 1 : 0
  name         = "sdn-sentinel-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.budget_email]
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }
}

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  count              = var.auto_stop_enabled ? 1 : 0
  name               = "sdn-sentinel-autostop"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

resource "aws_iam_role_policy" "scheduler" {
  count = var.auto_stop_enabled ? 1 : 0
  name  = "stop-lab-instances"
  role  = aws_iam_role.scheduler[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "ec2:StopInstances"
      Resource = [for i in aws_instance.vm : i.arn]
    }]
  })
}

resource "aws_scheduler_schedule" "autostop" {
  count                        = var.auto_stop_enabled ? 1 : 0
  name                         = "sdn-sentinel-autostop"
  schedule_expression          = var.auto_stop_cron
  schedule_expression_timezone = var.auto_stop_timezone

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ec2:stopInstances"
    role_arn = aws_iam_role.scheduler[0].arn
    input    = jsonencode({ InstanceIds = [for i in aws_instance.vm : i.id] })
  }
}
