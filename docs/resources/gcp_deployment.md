---
page_title: "act_gcp_deployment Resource - act"
subcategory: ""
description: |-
  Preview. Connects one GCP project or organization to Act through workload identity federation. Act impersonates a service account in service_account_project_id through its workload identity pool and checks that it can, before it stores anything. Admin Activity logs, which feed Act's audit-log source, are the admin_activity_logs permission group of an organization deployment. The preview needs the public-api-preview-operations--enabled flag on the tenant.
---

# act_gcp_deployment (Resource)

**Preview.** Connects one GCP project or organization to Act through workload identity federation. Act impersonates a service account in `service_account_project_id` through its workload identity pool and checks that it can, before it stores anything. Admin Activity logs, which feed Act's audit-log source, are the `admin_activity_logs` permission group of an organization deployment. The preview needs the `public-api-preview-operations--enabled` flag on the tenant.

## Example Usage

Read the onboarding values first, create the service account and its bindings with the Act module for GCP, then connect the project:

```terraform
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
```

`data.act_gcp_onboarding_parameters` is a read and creates nothing. Its `deployment_id`, `service_account_id` and `act_principal` are stable, so a plan you run again shows no change.

The Act module for GCP, `act-security/act/gcp`, creates the service account, grants it the roles Act needs and lets Act's workload identity principal impersonate it. Its `service_account_email` output depends on those IAM resources, and `depends_on = [module.act]` keeps the order explicit, so Terraform finishes the bindings before Act checks them. Act derives the service account email itself and the provider never sends it: `service_account_email` only orders the resources and is checked against what Act expects. When it differs, the apply stops before it creates anything.

## Organization and permission groups

To connect an organization, set `organization_id` and `service_account_project_id`, the project that hosts the service account, on the data source, the module and the resource. Pass the same `permission_groups` value to the module and the resource, so the group's permissions exist in GCP and Act turns the group on:

```terraform
locals {
  groups = {
    access_map          = {}
    admin_activity_logs = { logs_project = "my-logs-project", logs_region = "us-central1" }
    data_access_logs    = {}
  }
}

data "act_gcp_onboarding_parameters" "org" {
  organization_id            = "123456789012"
  service_account_project_id = "my-act-host-project"
}

module "act_org" {
  source = "act-security/act/gcp"

  organization_id    = "123456789012"
  project_id         = "my-act-host-project"
  act_principal      = data.act_gcp_onboarding_parameters.org.act_principal
  service_account_id = data.act_gcp_onboarding_parameters.org.service_account_id
  connector_id       = data.act_gcp_onboarding_parameters.org.deployment_id
  external_id        = data.act_gcp_onboarding_parameters.org.session_binding
  permission_groups  = local.groups
}

resource "act_gcp_deployment" "org" {
  deployment_id              = data.act_gcp_onboarding_parameters.org.deployment_id
  organization_id            = "123456789012"
  service_account_project_id = "my-act-host-project"
  service_account_email      = module.act_org.service_account_email
  permission_groups          = local.groups
  deletion_protection        = true

  depends_on = [module.act_org]
}
```

Act's audit-log source is the `admin_activity_logs` permission group. When Act verifies the deployment it registers the Pub/Sub subscription the group's sink writes to, so there is no separate resource for it. `data_access_logs` needs `admin_activity_logs`, and it does not turn Data Access logging on in GCP: do that with `google_organization_iam_audit_config`. A project deployment offers `access_map` only. An organization deployment sends every group on each create and change, so a group left out of `permission_groups` is off in Act, and `workspace_directory` is sent off because the module does not support it.

Act reports whether a chosen group works as `permission_group_statuses`. When a group is on and not `granted`, refresh shows a warning that names it. Act reports no group details, so `logs_project` and `logs_region` come from your configuration: after an import, the first apply sends them once.

## Verification

Act impersonates the service account through its workload identity pool before it stores anything. New IAM bindings can take several minutes to work everywhere in GCP, so while Act reports that they have not propagated yet, the provider asks again, backing off up to 30 seconds between attempts, for up to 7 minutes. A failure that cannot fix itself, such as a missing binding, stops once the same answer has come back for 30 seconds. A failed create stores nothing, so the next apply starts clean.

Use `timeouts` to cap the whole operation; the defaults are 9 minutes for create and update.

On success the apply prints a warning with the deployment's console link. It is not an error: it confirms that Act reached the target.

## When the IAM bindings break

If someone removes a binding, the next refresh reports `status = "failed"` with a warning, and the plan updates the deployment in place. Once the configuration has fixed the bindings, the apply asks Act to verify it again and the deployment is active in the same apply. Set `reverify_on_failure = false` to keep the warning without the extra update.

## Destroy

Destroying the resource disconnects the target: Act stops scanning and deletes what it held. The service account and its bindings stay in GCP, and the apply lists them in a warning. With `deletion_protection = true`, a plan that destroys or replaces the deployment fails before anything changes; changing the target, `deployment_id` or `service_account_project_id` replaces it, so turn protection off and apply that first. The provider has no default for `deletion_protection`: it sends the value only when you set it, and otherwise shows what Act stores. To stop managing the deployment without disconnecting it, use a `removed` block with `lifecycle { destroy = false }` on Terraform 1.7 and later, or `terraform state rm`.

## Preview

GCP deployments are a preview. The tenant needs the `public-api-preview-operations--enabled` flag, and without it every operation fails with a message that says so.

## State

Nothing in this resource is a secret. The state holds IDs, the principal Act federates through and the deployment's status. The provider keeps the deployment's ETag in private state and sends it with every change, so a change made in the Act console between plan and apply stops the apply instead of being overwritten.

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `deployment_id` (String) The deployment ID Act issued for this target, from `data.act_gcp_onboarding_parameters`. Act rejects any other value. Changing it replaces the deployment.
- `service_account_email` (String) The email of the service account Act impersonates. Pass `service_account_email` from the Act module: it depends on the IAM bindings, so Terraform creates them first. The provider never sends it. Act derives the account from `deployment_id` and `service_account_project_id`, and the provider fails before it creates anything when this value differs from what Act expects. Act reports it only once it verifies the deployment, so until then the provider keeps the configured value.

### Optional

- `deletion_protection` (Boolean) When true, Act refuses to delete the deployment and a plan that destroys it fails. The provider has no default: it sends the value only when you set it, and otherwise shows what Act stores. Leaving it out of a configuration that set it keeps the stored value.
- `deployment_method` (String) How the IAM bindings were made: `terraform` (default) or `cli`. Changing it updates the deployment in place. When you import a deployment set up another way, set its method.
- `name` (String) The name Act shows for the deployment, 1 to 64 characters. Act picks one when you leave it out. Changing it updates the deployment in place.
- `organization_id` (String) The GCP organization to connect, its numeric ID, covering every project under it. Set this or `project_id`. Changing it replaces the deployment.
- `permission_groups` (Attributes) The permission groups to turn on, in the shape of `permission_groups` of the Act module. Act always grants `access_map`. Leave this out for `access_map` alone, which is all a project deployment offers. An organization deployment sends every group explicitly, so a group left out here is off in Act. Pass the same value to the Act module so it grants the same permissions. A group Act reports `on` is part of the state, so a group someone turns on in the console shows as a change. (see [below for nested schema](#nestedatt--permission_groups))
- `project_id` (String) The GCP project to connect. Set this or `organization_id`. Changing it replaces the deployment.
- `reverify_on_failure` (Boolean) When the deployment is `failed`, plan a verification so the next apply makes it active again once the IAM bindings are fixed. Defaults to `true`. Only the provider uses it.
- `service_account_project_id` (String) The project that hosts the service account Act impersonates. Required with `organization_id`. With `project_id` it is the project itself. Changing it replaces the deployment.
- `tags` (Map of String) Act tags for the deployment, at most 50. They are not GCP labels.
- `timeouts` (Block, Optional) (see [below for nested schema](#nestedblock--timeouts))

### Read-Only

- `act_principal` (String) The principal the service account trusts through workload identity federation. Null for a deployment created before Act recorded it.
- `console_url` (String) The deployment's page in the Act console. Null when Act does not report one.
- `created_at` (String) When the deployment was created, in RFC 3339.
- `created_via` (String) `ui` or `api`. Null when Act does not know.
- `deployed_version` (String) The version Act detected.
- `error_code` (String) Why the deployment failed. Null unless failed.
- `error_message` (String) What Act saw when the deployment failed. Null unless failed.
- `id` (String) The deployment ID, equal to `deployment_id`.
- `permission_group_statuses` (Attributes List) Each permission group with whether it is on and what Act sees: `granted`, `cant_check`, `turned_off`, or the reason a chosen group is not granted. Null when the tenant lacks the preview. (see [below for nested schema](#nestedatt--permission_group_statuses))
- `session_binding` (String) The session name the workload identity pool admits for this deployment. Null for a deployment created before Act recorded it.
- `status` (String) `active` when Act can impersonate the service account, `failed` when it cannot.
- `update_available` (Boolean) True when the IAM bindings are older than the version Act recommends.
- `workload_identity_provider` (String) The workload identity provider Act federates through. Null for a deployment created before Act recorded it.

<a id="nestedatt--permission_groups"></a>
### Nested Schema for `permission_groups`

Optional:

- `access_map` (Attributes) Maps who can reach what in the project or organization. Always on: Act grants it whether or not you set it, so setting `access_map = {}` only lets you pass one `permission_groups` value to the Act module as well. (see [below for nested schema](#nestedatt--permission_groups--access_map))
- `admin_activity_logs` (Attributes) Reads Admin Activity audit logs of the organization through a Pub/Sub source, which Act registers when it verifies the deployment. Organization only. (see [below for nested schema](#nestedatt--permission_groups--admin_activity_logs))
- `data_access_logs` (Attributes) Reads Data Access audit logs. Needs `admin_activity_logs`. Organization only. (see [below for nested schema](#nestedatt--permission_groups--data_access_logs))

<a id="nestedatt--permission_groups--access_map"></a>
### Nested Schema for `permission_groups.access_map`


<a id="nestedatt--permission_groups--admin_activity_logs"></a>
### Nested Schema for `permission_groups.admin_activity_logs`

Optional:

- `logs_project` (String) The project that holds the log sink's Pub/Sub topic. Act reports no group details, so the provider keeps the configured value.
- `logs_region` (String) The region of the log sink's Pub/Sub topic, for example `us-central1`. Act reports no group details, so the provider keeps the configured value.


<a id="nestedatt--permission_groups--data_access_logs"></a>
### Nested Schema for `permission_groups.data_access_logs`



<a id="nestedblock--timeouts"></a>
### Nested Schema for `timeouts`

Optional:

- `create` (String) A string that can be [parsed as a duration](https://pkg.go.dev/time#ParseDuration) consisting of numbers and unit suffixes, such as "30s" or "2h45m". Valid time units are "s" (seconds), "m" (minutes), "h" (hours).
- `update` (String) A string that can be [parsed as a duration](https://pkg.go.dev/time#ParseDuration) consisting of numbers and unit suffixes, such as "30s" or "2h45m". Valid time units are "s" (seconds), "m" (minutes), "h" (hours).


<a id="nestedatt--permission_group_statuses"></a>
### Nested Schema for `permission_group_statuses`

Read-Only:

- `key` (String) The group: `access_map`, `admin_activity_logs`, `data_access_logs` or `workspace_directory`.
- `on` (Boolean) Whether the group is on.
- `status` (String) What Act sees for the group.

## Import

Import by `project/<project-id>`, `organization/<organization-id>` or the deployment ID:

```shell
terraform import act_gcp_deployment.this project/my-act-project
```

On Terraform 1.5 and later you can use an `import` block instead. When the onboarding data source returns `existing_deployment`, the target already has a deployment, for example one created in the Act console, and creating another fails with the `import` block to use.

```terraform
import {
  to = act_gcp_deployment.this
  id = "project/my-act-project"
}
```
