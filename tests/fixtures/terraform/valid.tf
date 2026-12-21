terraform {
  required_version = ">= 1.5.0"
}

variable "image" {
  type    = string
  default = "nginx:stable"
}

locals {
  image     = var.image
  enabled   = true
  instances = [for name in var.names : upper(name)]
}

resource "example" "web" {
  image     = local.image
  count     = local.enabled ? 1 : 0
  user_data = file("user-data.sh")

  dynamic "setting" {
    for_each = var.settings
    content {
      name  = setting.key
      value = setting.value
    }
  }
}

output "resource_id" {
  value     = example.web.id
  sensitive = true
}
