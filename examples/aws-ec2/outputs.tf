locals {
  public_ip  = local.need_eip ? aws_eip.this[0].public_ip : aws_instance.wanghole.public_ip
  server_url = var.enable_https_tunnels ? "https://${local.clean_dom}" : "http://${local.public_ip}:${var.listen_port}"
}

output "enabled_surfaces" {
  description = "Active product capabilities deployed on this instance."
  value = {
    private_mesh  = var.enable_mesh
    https_tunnels = var.enable_https_tunnels
  }
}

output "instance_id" {
  description = "EC2 instance ID hosting wanghole-server."
  value       = aws_instance.wanghole.id
}

output "public_ip" {
  description = "Public IPv4 address of the instance."
  value       = local.public_ip
}

output "server_url" {
  description = "Control and upgrade URL passed to `--server` by wanghole clients."
  value       = local.server_url
}

output "tunnel_wildcard_domain" {
  description = "Wildcard HTTPS ingress pattern when enable_https_tunnels is true."
  value       = var.enable_https_tunnels ? "https://*.${local.clean_dom}" : null
}

output "ssm_shell_command" {
  description = "Open an interactive shell on the instance via AWS SSM without opening SSH port 22."
  value       = var.enable_ssm ? "aws ssm start-session --region ${var.aws_region} --target ${aws_instance.wanghole.id}" : null
}

output "mint_auth_key_command" {
  description = "Command to run inside the instance to mint a reusable pre-auth key."
  value       = "sudo /usr/local/bin/wanghole-server key create --server http://127.0.0.1:${var.listen_port} --state /var/lib/wanghole/server.json --reusable --label default"
}

output "mesh_join_command" {
  description = "Command to connect a node to the private mesh VPN (null when enable_mesh is false)."
  value = !var.enable_mesh ? null : (
    var.require_auth_key
    ? "sudo wanghole up --server ${local.server_url} --auth-key <whk_key>"
    : "sudo wanghole up --server ${local.server_url}"
  )
}

output "https_tunnel_command" {
  description = "Command to expose local port 3000 at https://myapp.<tunnel_domain> (null when enable_https_tunnels is false)."
  value = !var.enable_https_tunnels ? null : (
    var.require_auth_key
    ? "wanghole tunnel http 3000 --server ${local.server_url} --subdomain myapp --auth-key <whk_key>"
    : "wanghole tunnel http 3000 --server ${local.server_url} --subdomain myapp"
  )
}
