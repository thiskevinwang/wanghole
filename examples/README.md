# Deployment examples

Each subdirectory contains self-contained infrastructure code to deploy `wanghole-server` on a cloud provider with minimal monthly cost. Every deployment lets you enable the private mesh VPN, the public HTTPS reverse tunnel ingress, or both independently.

| Directory | Provider | Default compute | Opt-in product capabilities |
| --- | --- | --- | --- |
| [aws-ec2](./aws-ec2/README.md) | AWS | `t4g.nano` ARM64 (`0.5 GiB` RAM) | `enable_mesh` (private VPN, UDP STUN, encrypted relay) and `enable_https_tunnels` (Route53 DNS, wildcard Let's Encrypt TLS on `:443`, HTTPS tunnels) |

Future provider modules such as `gcp-gce` and `azure-vm` belong as sibling directories under `examples/`.
