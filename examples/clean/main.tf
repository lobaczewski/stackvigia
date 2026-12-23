# Synthetic InfraPilot demo input. Inert scanner input, not deployment material.
# Expected: no confirmed findings.

resource "aws_s3_bucket" "demo_logs" {
  bucket = "infrapilot-demo-logs"
}

resource "aws_s3_bucket_acl" "demo_logs" {
  bucket = "infrapilot-demo-logs"
  acl    = "private"
}

resource "aws_security_group" "demo_bastion" {
  name = "demo-bastion"

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["192.0.2.0/24"]
  }
}
