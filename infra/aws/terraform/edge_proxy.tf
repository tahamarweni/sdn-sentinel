# =============================================================================
# Edge mode "proxy": a minimal DMZ reverse proxy (default).
#
#   Browser ──HTTPS 443──▶ edge (public subnet, Elastic IP, Caddy + Let's Encrypt)
#                              │  private VPC traffic only
#                              ▼
#                          VM2:8080 oauth2-proxy (Cognito OIDC) ──▶ SOC app
#
# The edge instance holds NO application secret: it terminates TLS and forwards.
# Authentication, sessions and RBAC are enforced behind it, on VM2.
# =============================================================================

locals {
  use_proxy  = var.edge_mode == "proxy"
  sslip_host = local.use_proxy ? "${replace(aws_eip.edge[0].public_ip, ".", "-")}.sslip.io" : ""
  proxy_host = local.use_proxy ? (var.public_hostname != "" ? var.public_hostname : local.sslip_host) : ""
  # With a custom hostname, the old sslip.io address permanently redirects to it.
  legacy_host = var.public_hostname != "" ? local.sslip_host : ""
}

resource "aws_eip" "edge" {
  count  = local.use_proxy ? 1 : 0
  domain = "vpc"
  tags   = { Name = "sdn-sentinel-edge" }
}

resource "aws_security_group" "edge_public" {
  count       = local.use_proxy ? 1 : 0
  name        = "sdn-sentinel-edge-public"
  description = "DMZ reverse proxy: HTTP/HTTPS from the Internet"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "sdn-sentinel-edge-public" }
}

resource "aws_vpc_security_group_ingress_rule" "edge_https" {
  count             = local.use_proxy ? 1 : 0
  security_group_id = aws_security_group.edge_public[0].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "Public HTTPS"
}

# Port 80 only serves the Let's Encrypt HTTP-01 challenge and redirects to HTTPS.
resource "aws_vpc_security_group_ingress_rule" "edge_http" {
  count             = local.use_proxy ? 1 : 0
  security_group_id = aws_security_group.edge_public[0].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "ACME HTTP-01 challenge and redirect to HTTPS"
}

resource "aws_vpc_security_group_egress_rule" "edge_to_auth_proxy" {
  count                        = local.use_proxy ? 1 : 0
  security_group_id            = aws_security_group.edge_public[0].id
  referenced_security_group_id = aws_security_group.vm2_edge.id
  ip_protocol                  = "tcp"
  from_port                    = var.edge_origin_port
  to_port                      = var.edge_origin_port
  description                  = "Forward to oauth2-proxy on VM2"
}

resource "aws_vpc_security_group_egress_rule" "edge_web" {
  for_each          = local.use_proxy ? { http = 80, https = 443 } : {}
  security_group_id = aws_security_group.edge_public[0].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  description       = "Outbound ${each.key} (apt, ACME, SSM)"
}

resource "aws_vpc_security_group_ingress_rule" "auth_proxy_from_edge" {
  count                        = local.use_proxy ? 1 : 0
  security_group_id            = aws_security_group.vm2_edge.id
  referenced_security_group_id = aws_security_group.edge_public[0].id
  ip_protocol                  = "tcp"
  from_port                    = var.edge_origin_port
  to_port                      = var.edge_origin_port
  description                  = "DMZ reverse proxy to oauth2-proxy"
}

resource "aws_instance" "edge" {
  count                       = local.use_proxy ? 1 : 0
  ami                         = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type               = var.edge_instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.edge_public[0].id]
  iam_instance_profile        = aws_iam_instance_profile.edge[0].name
  associate_public_ip_address = true

  user_data = templatefile("${path.module}/templates/edge-proxy.yaml.tftpl", {
    hostname   = local.proxy_host
    legacy     = local.legacy_host
    upstream   = "${var.vm2_private_ip}:${var.edge_origin_port}"
    acme_email = var.acme_email
  })
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    delete_on_termination = true
  }

  dynamic "credit_specification" {
    for_each = startswith(var.edge_instance_type, "t") ? [1] : []
    content {
      cpu_credits = "standard"
    }
  }

  lifecycle {
    ignore_changes = [ami]
  }

  tags = { Name = "sdn-sentinel-edge", Role = "edge" }
}

resource "aws_eip_association" "edge" {
  count         = local.use_proxy ? 1 : 0
  instance_id   = aws_instance.edge[0].id
  allocation_id = aws_eip.edge[0].id
}

# The edge only needs SSM (administration); no access to secrets or S3.
resource "aws_iam_role" "edge" {
  count              = local.use_proxy ? 1 : 0
  name               = "sdn-sentinel-edge"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "edge_ssm" {
  count      = local.use_proxy ? 1 : 0
  role       = aws_iam_role.edge[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "edge" {
  count = local.use_proxy ? 1 : 0
  name  = "sdn-sentinel-edge"
  role  = aws_iam_role.edge[0].name
}
