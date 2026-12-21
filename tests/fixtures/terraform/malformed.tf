resource "example" "broken" {
  password = "synthetic-terraform-sensitive-value"
  image    = [var.image
}
