variable "linear_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "act_linear_integration" "this" {
  client_id                = "4f2b0c9e7d1a4e3b8c6f5a2d1e0b9c8a"
  client_secret_wo         = var.linear_client_secret
  client_secret_wo_version = 1
}
