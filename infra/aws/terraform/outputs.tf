output "availability_zone" {
  value = local.az
}

output "instance_ids" {
  value = { for k, i in aws_instance.vm : k => i.id }
}

output "private_ips" {
  value = { for k, i in aws_instance.vm : k => i.private_ip }
}

output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "ssm_shell_commands" {
  value = { for k, i in aws_instance.vm : k => "aws ssm start-session --region ${var.region} --target ${i.id}" }
}

output "soc_tunnel_command" {
  description = "Private operator tunnel to the SOC app on VM2 (http://127.0.0.1:8502), bypassing the public edge."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.vm["vm2"].id} --document-name AWS-StartPortForwardingSession --parameters portNumber=8502,localPortNumber=8502"
}

output "ssh_config" {
  description = "Paste into ~/.ssh/config (SSH tunnelled through SSM, port 22 never opened)."
  value       = <<-EOT
    Host sdn-vm1
      HostName ${aws_instance.vm["vm1"].id}
      User ubuntu
      ProxyCommand aws ssm start-session --region ${var.region} --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p
    Host sdn-vm2
      HostName ${aws_instance.vm["vm2"].id}
      User ubuntu
      LocalForward 8502 127.0.0.1:8502
      ProxyCommand aws ssm start-session --region ${var.region} --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p
  EOT
}

# IAM policy for a "viewer" user (e.g. the professor):
# they can ONLY open a port-forward to VM2's SOC. No shell.
output "soc_viewer_policy_json" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "PortForwardSocOnly"
        Effect = "Allow"
        Action = "ssm:StartSession"
        Resource = [
          aws_instance.vm["vm2"].arn,
          "arn:aws:ssm:${var.region}::document/AWS-StartPortForwardingSession",
        ]
        Condition = { BoolIfExists = { "ssm:SessionDocumentAccessCheck" = "true" } }
      },
      {
        Sid      = "ManageOwnSessions"
        Effect   = "Allow"
        Action   = ["ssm:TerminateSession", "ssm:ResumeSession"]
        Resource = "arn:aws:ssm:*:*:session/$${aws:userid}-*"
      },
    ]
  })
}

output "public_url" {
  description = "The SOC platform's public HTTPS address (login required)."
  value       = local.public_url
}

output "cognito_user_pool_id" {
  value = aws_cognito_user_pool.soc.id
}

output "cognito_login_host" {
  value = local.cognito_host
}

output "edge_mode" {
  value = var.edge_mode
}

output "edge_public_ip" {
  value = local.use_cloudfront ? null : aws_eip.edge[0].public_ip
}

output "edge_instance_id" {
  value = local.use_proxy ? aws_instance.edge[0].id : null
}
