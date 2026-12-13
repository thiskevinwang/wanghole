# Deploy `wanghole-server` on AWS EC2

This Terraform module treats the private mesh VPN and the public HTTPS tunnel ingress as two independent product capabilities on one ARM64 `t4g.nano` Amazon Linux 2023 instance. You can deploy one, the other, or both.

## Three deployment modes

Set `enable_mesh` and `enable_https_tunnels` in `terraform.tfvars` to pick the exact footprint you want:

| Mode | Toggles | Server flags | AWS networking, DNS, and TLS provisioned |
| --- | --- | --- | --- |
| **A. Private mesh only** | `enable_mesh = true`, `enable_https_tunnels = false` | `--enable-mesh=true --enable-tunnels=false` | Opens TCP and UDP `:8080`. Creates no Route53 records, no Elastic IP, no ports `80` or `443`, and no Caddy service. |
| **B. HTTPS tunnels only** | `enable_mesh = false`, `enable_https_tunnels = true` | `--enable-mesh=false --enable-tunnels=true` on `127.0.0.1:8080` | Allocates an Elastic IP, creates `<tunnel_domain>` and `*.<tunnel_domain>` Route53 `A` records, grants zone-scoped DNS-01 IAM permissions, and runs Caddy wildcard TLS on TCP `:443` and `:80`. Opens no UDP ports and disables mesh registration and `/relay`. |
| **C. Both mesh and HTTPS tunnels** | `enable_mesh = true`, `enable_https_tunnels = true` | `--enable-mesh=true --enable-tunnels=true` on `127.0.0.1:8080` plus `--stun-addr 0.0.0.0:8080` | Combines Mode B's Elastic IP, Route53 wildcard DNS, and TLS `:443` control and tunnel ingress with UDP `:8080` for mesh STUN discovery. |

## Monthly cost breakdown (`us-east-1`)

| Resource | Specification | Approximate monthly cost (`730` hours) |
| --- | --- | --- |
| EC2 compute | `t4g.nano` (`2` vCPU Graviton2, `0.5 GiB` RAM) on-demand | `$3.07` (`~$1.05` with `use_spot = true`) |
| Public IPv4 address | Auto-assigned IP (Mode A) or attached Elastic IP (Modes B and C) | `$3.65` |
| Root disk | `8 GiB` encrypted `gp3` EBS volume | `$0.64` |
| VPC, subnet, IGW, security group, SSM | Dedicated `10.88.0.0/24` VPC, no NAT Gateway, no ALB | `$0.00` |
| Route53 Hosted Zone | Existing zone required only when `enable_https_tunnels = true` | `$0.50` per zone |
| **Total** | **Mode A (Mesh only) / Modes B and C (with Route53 zone)** | **`~$7.36` / `~$7.86`** (`~$5.34` / `~$5.84` on Spot) |

Cost notes:

- If your AWS account qualifies for the AWS Graviton free trial, set `instance_type = "t4g.micro"` to drop EC2 compute to `$0.00` during the trial period.
- Mode A leaves `allocate_eip = false` by default so stopping the instance releases the public IPv4 address instead of incurring AWS's idle Elastic IP fee. Modes B and C allocate an Elastic IP automatically so your Route53 `A` records stay valid across reboots.

## Prerequisites

1. Install Terraform `1.5` or newer and the AWS CLI.
2. Export AWS credentials in your shell (`aws configure` or `AWS_PROFILE`).
3. If you want shell access via `aws ssm start-session` without opening SSH port `22`, install the AWS Session Manager plugin.
4. If you enable `enable_https_tunnels = true`, have an existing Route53 Hosted Zone ID ready for `route53_zone_id`.

## Deploy

1. Copy the example variables file:

```sh
cd examples/aws-ec2
cp terraform.tfvars.example terraform.tfvars
```

2. Configure your chosen mode in `terraform.tfvars`:

For **Mode A (Private mesh only)**:

```hcl
enable_mesh          = true
enable_https_tunnels = false
```

For **Mode B (Domain, wildcard TLS, and HTTPS tunnels only)**:

```hcl
enable_mesh          = false
enable_https_tunnels = true
tunnel_domain        = "tunnel.example.com"
route53_zone_id      = "Z0123456789ABCDEFGHIJ"
acme_email           = "ops@example.com"
```

For **Mode C (Both private mesh and HTTPS tunnels)**:

```hcl
enable_mesh          = true
enable_https_tunnels = true
tunnel_domain        = "tunnel.example.com"
route53_zone_id      = "Z0123456789ABCDEFGHIJ"
acme_email           = "ops@example.com"
```

3. Initialize Terraform and apply the plan:

```sh
terraform init
terraform apply
```

### Deploy uncommitted local code instead of cloning Git

To test local edits before pushing to GitHub:

1. Set `git_repo_url = ""`, add `ssh_public_key`, and set `ssh_allowed_cidrs` to your workstation's `/32` IP in `terraform.tfvars`.
2. Run `terraform apply`.
3. Cross-compile `linux/arm64` locally and upload `/usr/local/bin/wanghole-server`:

```sh
./upload-local-build.sh "$(terraform output -raw public_ip)" ~/.ssh/id_ed25519
```

## Mint a pre-auth key and connect clients

1. Open an SSM shell on the instance:

```sh
aws ssm start-session --region us-east-1 --target "$(terraform output -raw instance_id)"
```

2. Mint a reusable pre-auth key:

```sh
sudo /usr/local/bin/wanghole-server key create \
  --server http://127.0.0.1:8080 \
  --state /var/lib/wanghole/server.json \
  --reusable \
  --label default
```

3. Connect clients to whichever capability you enabled:

- When `enable_mesh = true`, join the private mesh using `mesh_join_command`:

```sh
sudo ./bin/wanghole up \
  --server "$(terraform -chdir=examples/aws-ec2 output -raw server_url)" \
  --auth-key whk_...
```

- When `enable_https_tunnels = true`, expose a local HTTP or WebSocket service at `https://myapp.<tunnel_domain>` using `https_tunnel_command`:

```sh
./bin/wanghole tunnel http 3000 \
  --server "$(terraform -chdir=examples/aws-ec2 output -raw server_url)" \
  --subdomain myapp \
  --auth-key whk_...
```

## Tear down

To remove all provisioned resources and stop billing, run:

```sh
terraform destroy
```
