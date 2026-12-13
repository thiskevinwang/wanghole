locals {
  need_eip  = var.allocate_eip || var.enable_https_tunnels
  need_iam  = var.enable_ssm || var.enable_https_tunnels
  clean_dom = trimsuffix(trimspace(var.tunnel_domain), ".")
}

data "aws_availability_zones" "available" {
  state = "available"
}

# Latest Amazon Linux 2023 ARM64 AMI published by AWS in this region.
data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_vpc" "this" {
  cidr_block           = "10.88.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.name_prefix}-vpc"
  }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-igw"
  }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = "10.88.0.0/28"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = !local.need_eip

  tags = {
    Name = "${var.name_prefix}-public"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = {
    Name = "${var.name_prefix}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "wanghole" {
  name_prefix = "${var.name_prefix}-sg-"
  description = "Wanghole security group (mesh=${var.enable_mesh}, https_tunnels=${var.enable_https_tunnels})"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-sg"
  }
}

# Mesh-only TCP control/relay port (hidden behind TLS :443 when enable_https_tunnels is true).
resource "aws_vpc_security_group_ingress_rule" "mesh_control_tcp" {
  count             = var.enable_mesh && !var.enable_https_tunnels ? 1 : 0
  security_group_id = aws_security_group.wanghole.id
  description       = "Wanghole mesh control API and encrypted relay"
  ip_protocol       = "tcp"
  from_port         = var.listen_port
  to_port           = var.listen_port
  cidr_ipv4         = "0.0.0.0/0"
}

# Mesh UDP STUN port (provisioned whenever enable_mesh is true).
resource "aws_vpc_security_group_ingress_rule" "mesh_stun_udp" {
  count             = var.enable_mesh ? 1 : 0
  security_group_id = aws_security_group.wanghole.id
  description       = "Wanghole mesh UDP STUN reflexive endpoint discovery"
  ip_protocol       = "udp"
  from_port         = var.listen_port
  to_port           = var.listen_port
  cidr_ipv4         = "0.0.0.0/0"
}

# Public HTTPS tunnel ingress + TLS control/upgrade port (provisioned when enable_https_tunnels is true).
resource "aws_vpc_security_group_ingress_rule" "https_tls" {
  count             = var.enable_https_tunnels ? 1 : 0
  security_group_id = aws_security_group.wanghole.id
  description       = "Wildcard HTTPS tunnel ingress and TLS control/relay upgrades"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "http_redirect" {
  count             = var.enable_https_tunnels ? 1 : 0
  security_group_id = aws_security_group.wanghole.id
  description       = "HTTP to HTTPS redirect"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "tcp_tunnels" {
  count             = var.enable_https_tunnels && var.enable_tcp_tunnel_ports ? 1 : 0
  security_group_id = aws_security_group.wanghole.id
  description       = "Public TCP reverse tunnel ports"
  ip_protocol       = "tcp"
  from_port         = var.tcp_tunnel_port_min
  to_port           = var.tcp_tunnel_port_max
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  for_each          = toset(var.ssh_allowed_cidrs)
  security_group_id = aws_security_group.wanghole.id
  description       = "Operator SSH access"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "all_outbound" {
  security_group_id = aws_security_group.wanghole.id
  description       = "Outbound package, ACME, and Git fetches"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# IAM role shared by optional SSM shell access and optional Route53 DNS-01 ACME renewals.
data "aws_iam_policy_document" "ec2_assume_role" {
  count = local.need_iam ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  count              = local.need_iam ? 1 : 0
  name_prefix        = "${var.name_prefix}-role-"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role[0].json
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  count      = var.enable_ssm ? 1 : 0
  role       = aws_iam_role.instance[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "route53_acme" {
  count = var.enable_https_tunnels ? 1 : 0

  statement {
    sid       = "ZoneScopedACMEChallenge"
    actions   = ["route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"]
    resources = ["arn:aws:route53:::hostedzone/${var.route53_zone_id}"]
  }

  statement {
    sid       = "LookupZoneAndPollChange"
    actions   = ["route53:GetChange", "route53:ListHostedZonesByName", "route53:ListHostedZones"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "route53_acme" {
  count  = var.enable_https_tunnels ? 1 : 0
  name   = "${var.name_prefix}-route53-acme"
  role   = aws_iam_role.instance[0].id
  policy = data.aws_iam_policy_document.route53_acme[0].json
}

resource "aws_iam_instance_profile" "instance" {
  count       = local.need_iam ? 1 : 0
  name_prefix = "${var.name_prefix}-profile-"
  role        = aws_iam_role.instance[0].name
}

resource "aws_key_pair" "this" {
  count      = var.ssh_public_key != "" ? 1 : 0
  key_name   = "${var.name_prefix}-key"
  public_key = var.ssh_public_key
}

resource "aws_instance" "wanghole" {
  ami                         = nonsensitive(data.aws_ssm_parameter.al2023_arm64.value)
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.wanghole.id]
  associate_public_ip_address = !local.need_eip
  iam_instance_profile        = local.need_iam ? aws_iam_instance_profile.instance[0].name : null
  key_name                    = var.ssh_public_key != "" ? aws_key_pair.this[0].key_name : null

  dynamic "instance_market_options" {
    for_each = var.use_spot ? [1] : []
    content {
      market_type = "spot"
      spot_options {
        spot_instance_type             = "persistent"
        instance_interruption_behavior = "stop"
      }
    }
  }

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

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    aws_region           = var.aws_region
    enable_mesh          = var.enable_mesh
    enable_https_tunnels = var.enable_https_tunnels
    listen_port          = var.listen_port
    mesh_cidr            = var.mesh_cidr
    require_auth_key     = var.require_auth_key
    tunnel_domain        = local.clean_dom
    acme_email           = trimspace(var.acme_email)
    binary_url           = var.binary_url
    git_repo_url         = var.git_repo_url
    git_ref              = var.git_ref
  })

  lifecycle {
    precondition {
      condition     = var.enable_mesh || var.enable_https_tunnels
      error_message = "Enable at least one product surface: set enable_mesh = true, enable_https_tunnels = true, or both."
    }
    precondition {
      condition     = !var.enable_https_tunnels || (local.clean_dom != "" && trimspace(var.route53_zone_id) != "")
      error_message = "When enable_https_tunnels = true, both tunnel_domain and route53_zone_id must be non-empty."
    }
  }

  tags = {
    Name = "${var.name_prefix}-server"
  }
}

resource "aws_eip" "this" {
  count    = local.need_eip ? 1 : 0
  domain   = "vpc"
  instance = aws_instance.wanghole.id

  tags = {
    Name = "${var.name_prefix}-eip"
  }

  depends_on = [aws_internet_gateway.this]
}

# Route53 DNS records provisioned ONLY when the HTTPS tunnel surface is enabled.
resource "aws_route53_record" "tunnel_apex" {
  count   = var.enable_https_tunnels ? 1 : 0
  zone_id = var.route53_zone_id
  name    = local.clean_dom
  type    = "A"
  ttl     = 60
  records = [aws_eip.this[0].public_ip]
}

resource "aws_route53_record" "tunnel_wildcard" {
  count   = var.enable_https_tunnels ? 1 : 0
  zone_id = var.route53_zone_id
  name    = "*.${local.clean_dom}"
  type    = "A"
  ttl     = 60
  records = [aws_eip.this[0].public_ip]
}
