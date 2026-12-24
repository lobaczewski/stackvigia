# Synthetic StackVigia demo input. Inert scanner input, not deployment material.
# Expected: no confirmed findings and one unevaluated TF-002 check, because
# StackVigia does not evaluate Terraform variables.

variable "bucket_acl" {
  type = string
}

resource "aws_s3_bucket_acl" "demo_variable" {
  bucket = "stackvigia-demo-variable"
  acl    = var.bucket_acl
}
