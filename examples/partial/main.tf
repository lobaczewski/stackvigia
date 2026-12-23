# Synthetic InfraPilot demo input. Inert scanner input, not deployment material.
# Expected: TF-001 (high) and TF-002 (high), plus a parse warning for broken.yaml.

resource "aws_s3_bucket" "demo_logs" {
  bucket = "infrapilot-demo-logs"
}

resource "aws_s3_bucket_acl" "demo_logs" {
  bucket = "infrapilot-demo-logs"
  acl    = "public-read"
}

resource "aws_security_group" "demo_bastion" {
  name = "demo-bastion"

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
