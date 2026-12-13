variable "aws_region" {
  description = "AWS region to deploy into (us-east-1 or us-west-2 have the lowest t4g pricing)."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix applied to AWS resource names and Name tags."
  type        = string
  default     = "wanghole"
}

# ---------------------------------------------------------------------------
# Product Surface 1: Private Mesh VPN (opt-in / opt-out)
# ---------------------------------------------------------------------------

variable "enable_mesh" {
  description = "Deploy the private mesh VPN control plane, UDP STUN endpoint, and zero-knowledge encrypted relay."
  type        = bool
  default     = true
}

variable "mesh_cidr" {
  description = "IPv4 CIDR pool assigned to mesh VPN peers when enable_mesh is true."
  type        = string
  default     = "100.64.0.0/10"
}

# ---------------------------------------------------------------------------
# Product Surface 2: Domain, Wildcard TLS, and Public HTTPS Tunnels (opt-in / opt-out)
# ---------------------------------------------------------------------------

variable "enable_https_tunnels" {
  description = "Deploy Route53 DNS records, automatic Let's Encrypt wildcard TLS on port 443, and public HTTPS/WebSocket tunnel ingress."
  type        = bool
  default     = false
}

variable "tunnel_domain" {
  description = "Base domain for HTTPS tunnels when enable_https_tunnels is true (for example, tunnel.example.com). Provisions both <tunnel_domain> and *.<tunnel_domain>."
  type        = string
  default     = ""
}

variable "route53_zone_id" {
  description = "Existing Route53 Hosted Zone ID governing tunnel_domain (required when enable_https_tunnels is true)."
  type        = string
  default     = ""
}

variable "acme_email" {
  description = "Optional contact email passed to Let's Encrypt for certificate expiry notices when enable_https_tunnels is true."
  type        = string
  default     = ""
}

variable "enable_tcp_tunnel_ports" {
  description = "Open a public TCP port range on the security group for `wanghole tunnel tcp --remote-port <port>` (only active when enable_https_tunnels is true)."
  type        = bool
  default     = false
}

variable "tcp_tunnel_port_min" {
  description = "Lowest TCP port exposed when enable_tcp_tunnel_ports is true."
  type        = number
  default     = 20000
}

variable "tcp_tunnel_port_max" {
  description = "Highest TCP port exposed when enable_tcp_tunnel_ports is true."
  type        = number
  default     = 20010
}

# ---------------------------------------------------------------------------
# Shared Compute, Auth, and Access Settings
# ---------------------------------------------------------------------------

variable "instance_type" {
  description = "ARM64 Graviton instance type. t4g.nano (0.5 GiB RAM) is the cheapest on-demand option; use t4g.micro if eligible for the AWS Graviton free trial."
  type        = string
  default     = "t4g.nano"
}

variable "use_spot" {
  description = "Run the EC2 instance as a persistent Spot request to cut compute cost by roughly 65 percent."
  type        = bool
  default     = false
}

variable "allocate_eip" {
  description = "Attach a static Elastic IPv4 address even when enable_https_tunnels is false. Automatically forced true when enable_https_tunnels is true."
  type        = bool
  default     = false
}

variable "listen_port" {
  description = "Internal wanghole-server port (and public TCP/UDP port in mesh-only mode; UDP STUN port when both surfaces are enabled)."
  type        = number
  default     = 8080
}

variable "require_auth_key" {
  description = "Require pre-auth keys (whk_...) before new mesh nodes or tunnel clients can register."
  type        = bool
  default     = true
}

variable "enable_ssm" {
  description = "Attach AmazonSSMManagedInstanceCore so you can open a shell with `aws ssm start-session` without exposing SSH port 22."
  type        = bool
  default     = true
}

variable "ssh_public_key" {
  description = "Optional OpenSSH public key string (for example, ssh-ed25519 AAAA...) if you want direct SSH access or upload-local-build.sh."
  type        = string
  default     = ""
}

variable "ssh_allowed_cidrs" {
  description = "CIDR blocks permitted to reach TCP port 22 (for example, [\"203.0.113.10/32\"]). Leave empty to keep port 22 closed."
  type        = list(string)
  default     = []
}

variable "binary_url" {
  description = "Optional HTTPS URL to a prebuilt linux/arm64 wanghole-server binary. Takes precedence over git_repo_url when set."
  type        = string
  default     = ""
}

variable "git_repo_url" {
  description = "Git repository URL cloned and built on first boot when binary_url is empty. Set to empty string if deploying exclusively with upload-local-build.sh."
  type        = string
  default     = "https://github.com/thiskevinwang/wanghole.git"
}

variable "git_ref" {
  description = "Git branch, tag, or commit to build when git_repo_url is used."
  type        = string
  default     = "main"
}
