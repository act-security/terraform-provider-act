variable "shift_api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "act_shift_integration" "this" {
  api_key_wo         = var.shift_api_key
  api_key_wo_version = 1
}
