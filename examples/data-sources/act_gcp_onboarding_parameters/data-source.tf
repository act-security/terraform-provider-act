data "act_gcp_onboarding_parameters" "this" {
  project_id = "my-act-project"
}

output "act_principal" {
  value = data.act_gcp_onboarding_parameters.this.act_principal
}

output "service_account_id" {
  value = data.act_gcp_onboarding_parameters.this.service_account_id
}
