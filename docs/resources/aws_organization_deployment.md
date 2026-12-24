---
page_title: "act_aws_organization_deployment Resource - act"
subcategory: ""
description: |-
  Connects an AWS organization to Act, either the whole root or a set of organizational units, through an IAM role in the management account or a StackSets delegated administrator account. Act verifies the role and the organization before it stores anything.
---

# act_aws_organization_deployment (Resource)

Connects an AWS organization to Act, either the whole root or a set of organizational units, through an IAM role in the management account or a StackSets delegated administrator account. Act verifies the role and the organization before it stores anything.

## Example Usage

Create the role in the management account, or in a StackSets delegated administrator account, then connect the organization:

```terraform
data "act_aws_onboarding_parameters" "this" {
  organization_id = "o-abcdefghij"
}

resource "aws_iam_role" "act" {
  name               = data.act_aws_onboarding_parameters.this.role_name
  assume_role_policy = data.act_aws_onboarding_parameters.this.assume_role_policy_json
}

resource "aws_iam_role_policy_attachment" "act" {
  for_each   = toset(coalesce(data.act_aws_onboarding_parameters.this.managed_policy_arns, []))
  role       = aws_iam_role.act.name
  policy_arn = each.value
}

resource "aws_iam_role_policy" "act" {
  for_each = coalesce(data.act_aws_onboarding_parameters.this.custom_policy_documents, {})
  role     = aws_iam_role.act.name
  name     = each.key
  policy   = each.value
}

resource "act_aws_organization_deployment" "this" {
  deployment_id           = data.act_aws_onboarding_parameters.this.deployment_id
  organization_id         = "o-abcdefghij"
  root_id                 = "r-ab12"
  excluded_account_ids    = ["333333333333"]
  role_arn                = aws_iam_role.act.arn
  external_id_key_version = data.act_aws_onboarding_parameters.this.external_id_key_version

  depends_on = [aws_iam_role_policy_attachment.act, aws_iam_role_policy.act]
}
```

Member accounts need a role too. Deploy `cloudformation_template_url` from the onboarding data source as a service-managed StackSet to the same root or organizational units. Act reads the accounts from the StackSet, so it never waits for the rollout: use `act_deployment_coverage` to see how far it got.

## Scope

Set `root_id` to cover the whole organization, or `organizational_unit_ids` to cover some units. To leave a unit out, list the others. `excluded_account_ids` leaves single accounts out. Changing the scope updates the deployment in place: update the StackSet targets first, then Act checks that the StackSet covers the new scope before it stores it. A deployment created before Act keyed organizations on their ID keeps the scope it was created with; replace it to change the scope.

A StackSet accepts at most 850 characters of target IDs. When the units do not fit, the plan fails and suggests `root_id` with `excluded_account_ids`.

## Permission groups

Act's role has a core set of permissions plus three optional permission groups, all on by default. When the role leaves a group out, list its capability in `disabled_capabilities` so Act does not expect those permissions. Changing the list updates the deployment in place.

| Capability | Permission group | Without it, Act cannot read |
|---|---|---|
| `eks_cluster_access` | `kubernetes` | Kubernetes objects inside EKS clusters |
| `cloudtrail_logs` | `cloudtrail_logs` | CloudTrail log files in S3 and log events in CloudWatch Logs |
| `ai_services` | `ai_services` | Bedrock, Bedrock AgentCore, OpenSearch Serverless and SageMaker model package group details |

The Act module for AWS, `act-security/act/aws//modules/organization`, takes the groups as `permission_groups` and outputs the list to pass:

```terraform
module "act" {
  source  = "act-security/act/aws//modules/organization"
  version = "1.0.0"

  deployment_id     = data.act_aws_onboarding_parameters.this.deployment_id
  role_name         = data.act_aws_onboarding_parameters.this.role_name
  external_id       = data.act_aws_onboarding_parameters.this.external_id
  act_principal_arn = data.act_aws_onboarding_parameters.this.act_principal_arn
  permission_groups = { kubernetes = {}, cloudtrail_logs = {} }
}

resource "act_aws_organization_deployment" "this" {
  deployment_id           = data.act_aws_onboarding_parameters.this.deployment_id
  organization_id         = module.act.organization_id
  root_id                 = module.act.root_id
  organizational_unit_ids = module.act.organizational_unit_ids
  role_arn                = module.act.role_arn
  external_id_key_version = data.act_aws_onboarding_parameters.this.external_id_key_version
  disabled_capabilities   = module.act.disabled_capabilities
}
```

## Verification

Act assumes the role, checks that its account belongs to the organization and is the management or delegated administrator account, and checks the external ID, before it stores anything. While AWS answers `AccessDenied` for a new role, the provider asks again for up to 2 minutes. A failure that cannot fix itself stops once the same answer has come back for 30 seconds, which gives AWS time to propagate a trust policy fixed in the same apply, and a failed create stores nothing. Use `timeouts` to cap the operation; the defaults are 5 minutes for create and update.

## Deletion protection

`deletion_protection` defaults to `true` here, so a plan that would destroy the deployment fails before anything changes, and destroying the configuration never removes member roles while the deployment survives. Changing `deployment_method` replaces the deployment and fails the same way. Set `deletion_protection = false` and apply before you destroy or replace it. Destroying it disconnects the organization and lists what still trusts Act in a warning. To stop managing the deployment without disconnecting it, use a `removed` block with `lifecycle { destroy = false }` on Terraform 1.7 and later, or `terraform state rm`.

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `deployment_id` (String) The deployment ID Act issued for this target, from `data.act_aws_onboarding_parameters`. Act rejects any other value. Changing it replaces the deployment.
- `organization_id` (String) The AWS organization ID, `o-` followed by 10 to 32 characters. Act checks that the role's account belongs to it. Changing it replaces the deployment. A deployment created before Act keyed organizations on this ID takes the configured value in place.
- `role_arn` (String) The ARN of the IAM role Act assumes. Reference the role resource so Terraform creates the role first. Changing it updates the deployment in place and Act verifies the new role.

### Optional

- `allowed_regions` (Set of String) The AWS regions Act scans, such as `us-east-1`. Leave it out to scan every region.
- `deletion_protection` (Boolean) When true, Act refuses to delete the deployment and a plan that destroys it fails. Defaults to `true`.
- `deployment_method` (String) How the role was deployed: `terraform` (default) or `cloudformation`. Act cannot change it in place, so changing it replaces the deployment: on a protected deployment, set `deletion_protection = false` and apply that first, or the plan fails. When you import a deployment set up with CloudFormation, set `cloudformation`.
- `disabled_capabilities` (Set of String) Act capabilities the role was deployed without, so Act does not expect their permissions: `eks_cluster_access` (Kubernetes inside EKS clusters), `cloudtrail_logs` (CloudTrail log files and log events) and `ai_services` (Bedrock, Bedrock AgentCore, OpenSearch Serverless and SageMaker details). Leave it out when the role has every permission group.
- `excluded_account_ids` (Set of String) Member accounts Act leaves out, as 12-digit IDs.
- `external_id_key_version` (Number) The key version of the external ID, from `data.act_aws_onboarding_parameters`. Passing it pins the external ID the role trusts, so a key rotation between plan and apply cannot change it. It only changes when `external_id_source` moves from `legacy` to `derived`. Null for a legacy external ID.
- `external_id_source` (String) `derived` for an external ID Act derives from the deployment, or `legacy` for one stored by an older onboarding. Changing `legacy` to `derived` rotates it: Act checks that the role trusts the derived value first. `derived` cannot go back to `legacy`.
- `member_role_name` (String) The name of the role in each member account, `ActSecurityRole-<deployment_id>`. Act does not support custom member role names yet, so the plan fails when this is set to another value. Leave it out, or pass the module's `member_role_name` output.
- `member_role_path` (String) The IAM path of the member roles, `/`. Act does not support custom member role paths yet, so the plan fails when this is set to another value.
- `name` (String) The name Act shows for the deployment, 1 to 64 characters. Act picks one when you leave it out. Changing it updates the deployment in place.
- `organizational_unit_ids` (Set of String) The organizational units to cover, `ou-...`. Set this or `root_id`. To leave a sandbox OU out, list the other OUs. Changing them updates the deployment in place once the StackSet targets them, and Act verifies it again.
- `reverify_on_failure` (Boolean) When the deployment is `failed`, plan a verification so the next apply makes it active again once the role is fixed. Defaults to `true`. Only the provider uses it.
- `root_id` (String) The organization root ID, `r-...`, to cover every account. Set this or `organizational_unit_ids`. Changing the scope updates the deployment in place and Act verifies it again.
- `tags` (Map of String) Act tags for the deployment, at most 50. They are not AWS tags.
- `timeouts` (Block, Optional) (see [below for nested schema](#nestedblock--timeouts))

### Read-Only

- `console_url` (String) The deployment's page in the Act console. Null when Act does not report one.
- `created_at` (String) When the deployment was created, in RFC 3339.
- `deployed_version` (String) The role version Act detected.
- `error_code` (String) Why the deployment failed. Null while active.
- `error_message` (String) What Act saw when the deployment failed. Null while active.
- `external_id` (String) The external ID the role's trust policy must require. Not a secret.
- `id` (String) The deployment ID, equal to `deployment_id`.
- `management_account_id` (String) The organization's management account, as AWS reports it.
- `status` (String) `active` when Act can use the role, `failed` when it cannot.
- `update_available` (Boolean) True when the role is older than the version Act recommends.

<a id="nestedblock--timeouts"></a>
### Nested Schema for `timeouts`

Optional:

- `create` (String) A string that can be [parsed as a duration](https://pkg.go.dev/time#ParseDuration) consisting of numbers and unit suffixes, such as "30s" or "2h45m". Valid time units are "s" (seconds), "m" (minutes), "h" (hours).
- `update` (String) A string that can be [parsed as a duration](https://pkg.go.dev/time#ParseDuration) consisting of numbers and unit suffixes, such as "30s" or "2h45m". Valid time units are "s" (seconds), "m" (minutes), "h" (hours).

## Import

Import by the organization ID, the root ID or the deployment ID:

```shell
terraform import act_aws_organization_deployment.this o-abcdefghij
```

On Terraform 1.5 and later you can use an `import` block with the same IDs.
