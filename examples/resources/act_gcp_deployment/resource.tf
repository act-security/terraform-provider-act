variable "project_id" {
  type = string
}

data "act_gcp_onboarding_parameters" "this" {
  project_id = var.project_id
}

module "act" {
  source = "act-security/act/gcp"

  project_id         = var.project_id
  act_principal      = data.act_gcp_onboarding_parameters.this.act_principal
  service_account_id = data.act_gcp_onboarding_parameters.this.service_account_id
  connector_id       = data.act_gcp_onboarding_parameters.this.deployment_id
  external_id        = data.act_gcp_onboarding_parameters.this.session_binding
}

resource "act_gcp_deployment" "this" {
  deployment_id         = data.act_gcp_onboarding_parameters.this.deployment_id
  project_id            = var.project_id
  service_account_email = module.act.service_account_email
  tags                  = { team = "platform" }

  depends_on = [module.act]
}
