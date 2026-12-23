# InfraPilot examples

Every file in this directory is **synthetic, inert scanner input** for demonstrating InfraPilot. These files are not infrastructure recommendations, not deployment material, and not taken from any real environment. Do not run `terraform init`, `plan` or `apply`, or `kubectl apply`, against them, and do not connect them to a cloud account or cluster. InfraPilot itself only reads them.

Names are generic (`demo-web`, `infrapilot-demo-logs`), hosts use the reserved `example.invalid` domain, and the only CIDR besides `0.0.0.0/0` is `192.0.2.0/24`, a range reserved for documentation (RFC 5737). The files contain no credentials, account IDs, real hostnames or personal data. `tests/test_examples.py` checks the expected results and runs simple pattern checks for credential-like content; those checks are not a complete secret scanner.

| Directory | Contents | Expected result |
| --- | --- | --- |
| [`clean/`](clean/) | Terraform and a Kubernetes Deployment with the declarations the rules look for | Exit `0`, no confirmed findings |
| [`findings/`](findings/) | The same configuration with six deliberate problems | Exit `1`, one finding per rule: TF-001, TF-002, K8S-001 (high); K8S-002, K8S-003, K8S-004 (medium) |
| [`partial/`](partial/) | The findings Terraform file plus a deliberately malformed YAML file | Exit `4`: an `INVALID_YAML` warning, and the two Terraform findings are still reported |
| [`unresolved/`](unresolved/) | An S3 ACL set from a Terraform variable | Exit `0`, no findings, one unevaluated TF-002 check |

"No confirmed findings" means that none of the six rules matched the declared configuration. It does not mean the configuration is secure.

`findings/main.tf` and `clean/main.tf` differ only in the declarations the rules check, so `diff -u examples/findings/main.tf examples/clean/main.tf` shows the before and after. The same is true of the two `deployment.yaml` files.

See [the demo script](../docs/DEMO.md) for the commands and their observed output, and [the rule reference](../docs/RULES.md) for what each rule checks.

These files are in the repository and the source distribution (sdist). They are not installed with the wheel.
