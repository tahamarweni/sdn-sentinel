# =============================================================================
# Public edge: the ONLY Internet entry point of the platform.
#
#   Browser ──HTTPS──▶ CloudFront (+ AWS WAF) ──VPC origin (private)──▶ VM2:8080
#                                                   oauth2-proxy (Cognito OIDC)
#                                                          │ identity + groups headers
#                                                          ▼
#                                              SOC app on 127.0.0.1:8502
#
# Neither server has a public IP. The OpenFlow controller, switches and
# internal APIs are never reachable from the Internet.
# =============================================================================

# ---------------------------------------------------------------- Identity (Cognito)
resource "aws_cognito_user_pool" "soc" {
  name                = "sdn-sentinel-soc"
  deletion_protection = "INACTIVE"
  user_pool_tier      = "ESSENTIALS"
  mfa_configuration   = "OPTIONAL"

  software_token_mfa_configuration {
    enabled = true
  }

  username_configuration {
    case_sensitive = false
  }

  # No self sign-up: accounts are provisioned by the operator only.
  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 7
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "admin_only"
      priority = 1
    }
  }
}

# RBAC: operators may approve mitigations and inject faults; viewers are read-only.
resource "aws_cognito_user_group" "operators" {
  name         = "operators"
  user_pool_id = aws_cognito_user_pool.soc.id
  description  = "Full SOC operator: approve/reject actions, run scenarios, inject faults"
  precedence   = 1
}

resource "aws_cognito_user_group" "viewers" {
  name         = "viewers"
  user_pool_id = aws_cognito_user_pool.soc.id
  description  = "Read-only access to dashboards, incidents and reports"
  precedence   = 10
}

resource "aws_cognito_user_pool_domain" "soc" {
  domain                = "sdn-sentinel-${data.aws_caller_identity.current.account_id}"
  user_pool_id          = aws_cognito_user_pool.soc.id
  managed_login_version = 2
}

resource "aws_cognito_user_pool_client" "soc" {
  name                                 = "sdn-sentinel-soc-web"
  user_pool_id                         = aws_cognito_user_pool.soc.id
  generate_secret                      = true
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["${local.public_url}/oauth2/callback"]
  logout_urls                          = ["${local.public_url}/signed-out"]
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true

  access_token_validity  = 1
  id_token_validity      = 1
  refresh_token_validity = var.session_hours
  token_validity_units {
    access_token  = "hours"
    id_token      = "hours"
    refresh_token = "hours"
  }
}

# Sign-in page styled like the platform: light theme, brand logo, teal actions.
resource "aws_cognito_managed_login_branding" "soc" {
  user_pool_id = aws_cognito_user_pool.soc.id
  client_id    = aws_cognito_user_pool_client.soc.id
  settings     = jsonencode(jsondecode(file("${path.module}/branding/settings.json")))

  asset {
    category   = "FORM_LOGO"
    color_mode = "LIGHT"
    extension  = "SVG"
    bytes      = filebase64("${path.module}/branding/form-logo.svg")
  }

  asset {
    category   = "FAVICON_SVG"
    color_mode = "LIGHT"
    extension  = "SVG"
    bytes      = filebase64("${path.module}/branding/favicon.svg")
  }
}

# ---------------------------------------------------------------- Runtime secrets (SSM Parameter Store)
resource "random_password" "cookie_secret" {
  length  = 32
  special = false
}

# Bearer token between the SOC API (VM2) and the lab agent (VM1).
resource "random_password" "lab_agent_token" {
  length  = 48
  special = false
}

locals {
  use_cloudfront = var.edge_mode == "cloudfront"
  public_host    = local.use_cloudfront ? aws_cloudfront_distribution.soc[0].domain_name : local.proxy_host
  public_url     = "https://${local.public_host}"
  cognito_host   = "${aws_cognito_user_pool_domain.soc.domain}.auth.${var.region}.amazoncognito.com"
  oidc_issuer    = "https://cognito-idp.${var.region}.amazonaws.com/${aws_cognito_user_pool.soc.id}"
  cognito_logout = "https://${local.cognito_host}/logout?client_id=${aws_cognito_user_pool_client.soc.id}&logout_uri=${urlencode("${local.public_url}/signed-out")}"
  edge_params = {
    "edge/public_url"      = { type = "String", value = local.public_url }
    "oauth2/issuer_url"    = { type = "String", value = local.oidc_issuer }
    "oauth2/client_id"     = { type = "String", value = aws_cognito_user_pool_client.soc.id }
    "oauth2/logout_url"    = { type = "String", value = local.cognito_logout }
    "oauth2/client_secret" = { type = "SecureString", value = aws_cognito_user_pool_client.soc.client_secret }
    "oauth2/cookie_secret" = { type = "SecureString", value = random_password.cookie_secret.result }
    "lab/agent_token"      = { type = "SecureString", value = random_password.lab_agent_token.result }
  }
}

resource "aws_ssm_parameter" "edge" {
  for_each = local.edge_params
  name     = "/sdn-sentinel/${each.key}"
  type     = each.value.type
  value    = each.value.value
}

# ---------------------------------------------------------------- Origin access (VPC origin)
data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

# Dedicated SG (the CloudFront prefix list weighs ~55 rules on its own).
resource "aws_security_group" "vm2_edge" {
  name        = "sdn-security-vm2-edge"
  description = "CloudFront VPC origin to the auth proxy only"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "sdn-security-vm2-edge" }
}

resource "aws_vpc_security_group_ingress_rule" "edge_from_cloudfront" {
  count             = local.use_cloudfront ? 1 : 0
  security_group_id = aws_security_group.vm2_edge.id
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = var.edge_origin_port
  to_port           = var.edge_origin_port
  description       = "CloudFront origin-facing to oauth2-proxy"
}

resource "aws_cloudfront_vpc_origin" "soc" {
  count = local.use_cloudfront ? 1 : 0
  vpc_origin_endpoint_config {
    name                   = "sdn-sentinel-soc"
    arn                    = aws_instance.vm["vm2"].arn
    http_port              = var.edge_origin_port
    https_port             = 443
    origin_protocol_policy = "http-only"
    origin_ssl_protocols {
      items    = ["TLSv1.2"]
      quantity = 1
    }
  }
}

# ---------------------------------------------------------------- CloudFront
data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_origin_request_policy" "all_viewer" {
  name = "Managed-AllViewer"
}

resource "aws_cloudfront_response_headers_policy" "soc" {
  count   = local.use_cloudfront ? 1 : 0
  name    = "sdn-sentinel-security-headers"
  comment = "HSTS, no sniffing, no framing, strict referrer"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = false
      override                   = true
    }
    content_type_options {
      override = true
    }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    xss_protection {
      protection = true
      mode_block = true
      override   = true
    }
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = "camera=(), microphone=(), geolocation=()"
      override = true
    }
  }
}

resource "aws_cloudfront_distribution" "soc" {
  count           = local.use_cloudfront ? 1 : 0
  enabled         = true
  comment         = "SDN Sentinel SOC"
  http_version    = "http2and3"
  is_ipv6_enabled = true
  price_class     = "PriceClass_100"
  web_acl_id      = var.enable_waf ? aws_wafv2_web_acl.edge[0].arn : null

  origin {
    origin_id   = "soc-vm2"
    domain_name = aws_instance.vm["vm2"].private_dns

    vpc_origin_config {
      vpc_origin_id            = aws_cloudfront_vpc_origin.soc[0].id
      origin_read_timeout      = 60
      origin_keepalive_timeout = 60
    }
  }

  default_cache_behavior {
    target_origin_id           = "soc-vm2"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = data.aws_cloudfront_origin_request_policy.all_viewer.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.soc[0].id
    compress                   = true
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

# ---------------------------------------------------------------- AWS WAF (CloudFront scope lives in us-east-1)
resource "aws_wafv2_web_acl" "edge" {
  count    = local.use_cloudfront && var.enable_waf ? 1 : 0
  provider = aws.us_east_1
  name     = "sdn-sentinel-edge"
  scope    = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "rate-limit-per-ip"
    priority = 0
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = 2000
        aggregate_key_type    = "IP"
        evaluation_window_sec = 300
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit-per-ip"
      sampled_requests_enabled   = true
    }
  }

  dynamic "rule" {
    for_each = [
      { name = "AWSManagedRulesAmazonIpReputationList", priority = 1 },
      { name = "AWSManagedRulesCommonRuleSet", priority = 2 },
      { name = "AWSManagedRulesKnownBadInputsRuleSet", priority = 3 },
    ]
    content {
      name     = rule.value.name
      priority = rule.value.priority
      override_action {
        none {}
      }
      statement {
        managed_rule_group_statement {
          name        = rule.value.name
          vendor_name = "AWS"
          # JSON API bodies can exceed the 8 KB body inspection default.
          dynamic "rule_action_override" {
            for_each = rule.value.name == "AWSManagedRulesCommonRuleSet" ? ["SizeRestrictions_BODY"] : []
            content {
              name = rule_action_override.value
              action_to_use {
                count {}
              }
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.value.name
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "sdn-sentinel-edge"
    sampled_requests_enabled   = true
  }
}
