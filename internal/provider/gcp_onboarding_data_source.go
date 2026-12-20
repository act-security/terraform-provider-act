package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/act-security/terraform-provider-act/internal/apigen"
)

var (
	gcpProjectPattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	gcpOrganizationPattern = regexp.MustCompile(`^\d{1,20}$`)
)

const (
	gcpProjectMessage      = "must be a GCP project ID: 6 to 30 lowercase letters, digits or hyphens, starting with a letter"
	gcpOrganizationMessage = "must be a GCP organization ID: up to 20 digits"
)

type gcpOnboardingDataSource struct{ actDataSource }

type gcpOnboardingModel struct {
	ProjectID                types.String             `tfsdk:"project_id"`
	OrganizationID           types.String             `tfsdk:"organization_id"`
	ServiceAccountProjectID  types.String             `tfsdk:"service_account_project_id"`
	Variant                  types.String             `tfsdk:"variant"`
	DeploymentID             types.String             `tfsdk:"deployment_id"`
	ExistingDeployment       *existingDeploymentModel `tfsdk:"existing_deployment"`
	SessionBinding           types.String             `tfsdk:"session_binding"`
	ServiceAccountID         types.String             `tfsdk:"service_account_id"`
	ServiceAccountEmail      types.String             `tfsdk:"service_account_email"`
	ActPrincipal             types.String             `tfsdk:"act_principal"`
	WorkloadIdentityPool     types.String             `tfsdk:"workload_identity_pool"`
	WorkloadIdentityProvider types.String             `tfsdk:"workload_identity_provider"`
	PredefinedRoles          []types.String           `tfsdk:"predefined_roles"`
	CustomRolePermissions    []types.String           `tfsdk:"custom_role_permissions"`
	ModuleSource             types.String             `tfsdk:"module_source"`
	ModuleVersion            types.String             `tfsdk:"module_version"`
	ModuleSha256             types.String             `tfsdk:"module_sha256"`
	PermissionsHash          types.String             `tfsdk:"permissions_hash"`
	DeploymentVersion        types.String             `tfsdk:"deployment_version"`
	ModuleVersions           []moduleVersionModel     `tfsdk:"module_versions"`
}

var (
	_ datasource.DataSourceWithConfigValidators = (*gcpOnboardingDataSource)(nil)
	_ datasource.DataSourceWithValidateConfig   = (*gcpOnboardingDataSource)(nil)
)

func NewGcpOnboardingParametersDataSource() datasource.DataSource {
	return &gcpOnboardingDataSource{}
}

func (d *gcpOnboardingDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gcp_onboarding_parameters"
}

func (d *gcpOnboardingDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "**Preview.** The values a GCP project or organization needs before it can connect to Act: the deployment ID, the session binding, the service account and the workload identity pool and provider Act federates through. A read, it creates nothing. For a target that already has a deployment, every value is the deployment's own. The preview needs the `public-api-preview-operations--enabled` flag on the tenant.",
		Attributes: map[string]schema.Attribute{
			"project_id": schema.StringAttribute{
				MarkdownDescription: "The GCP project to connect. Set this or `organization_id`.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(gcpProjectPattern, gcpProjectMessage)},
			},
			"organization_id": schema.StringAttribute{
				MarkdownDescription: "The GCP organization to connect, its numeric ID. Set this or `project_id`. Needs `service_account_project_id`.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(gcpOrganizationPattern, gcpOrganizationMessage)},
			},
			"service_account_project_id": schema.StringAttribute{
				MarkdownDescription: "The project that hosts the service account Act uses. Required with `organization_id`. With `project_id` it must equal `project_id`, which is also its default.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(gcpProjectPattern, gcpProjectMessage)},
			},
			"variant": schema.StringAttribute{
				MarkdownDescription: "Set only for a second deployment over the same target: up to 32 lowercase letters, digits and hyphens.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(variantPattern, "must be 1 to 32 lowercase letters, digits or hyphens")},
			},
			"deployment_id": computedString("The deployment ID Act issued for this target. Pass it to `deployment_id` of `act_gcp_deployment`."),
			"existing_deployment": schema.SingleNestedAttribute{
				MarkdownDescription: "The deployment that already covers this target, for example one created in the Act console. Null when there is none. Import it rather than creating another.",
				Computed:            true,
				Attributes: map[string]schema.Attribute{
					"id":          computedString("The deployment ID."),
					"status":      computedString("`active` or `failed`."),
					"created_via": computedString("`ui` or `api`. Null when Act does not know."),
				},
			},
			"session_binding":            computedString("The session name the workload identity pool admits for this deployment. Pass it to the Act module as `external_id`. Not a secret."),
			"service_account_id":         computedString("The account ID to give the service account Act impersonates."),
			"service_account_email":      computedString("The email the service account gets in `service_account_project_id`. `act_gcp_deployment` takes the email from the Act module instead, so Terraform creates the service account first."),
			"act_principal":              computedString("The principal the service account must trust through workload identity federation."),
			"workload_identity_pool":     computedString("The workload identity pool Act federates through."),
			"workload_identity_provider": computedString("The workload identity provider in that pool."),
			"predefined_roles":           computedStrings("The predefined roles to grant the service account."),
			"custom_role_permissions":    computedStrings("The permissions of the custom role to grant the service account."),
			"module_source":              computedString("The registry address of the Act module for GCP. Null until Act publishes versioned modules and templates."),
			"module_version":             computedString("The module version Act recommends for this tenant. Null until Act publishes versioned modules and templates."),
			"module_sha256":              computedString("The SHA-256 of the recommended module release. Null until Act publishes versioned modules and templates."),
			"permissions_hash":           computedString("A hash of the permissions the recommended module grants. Null until Act publishes versioned modules and templates."),
			"deployment_version":         computedString("The version the recommended module deploys. Null until Act publishes versioned modules and templates."),
			"module_versions": schema.ListNestedAttribute{
				MarkdownDescription: "Every module version Act accepts today. Null until Act publishes versioned modules and templates.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"version":            computedString("The module version."),
					"sha256":             computedString("The SHA-256 of the release."),
					"permissions_hash":   computedString("A hash of the permissions it grants."),
					"deployment_version": computedString("The version it deploys."),
				}},
			},
		},
	}
}

func (d *gcpOnboardingDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{datasourcevalidator.ExactlyOneOf(path.MatchRoot("project_id"), path.MatchRoot("organization_id"))}
}

func (d *gcpOnboardingDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	var model gcpOnboardingModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &model)...); resp.Diagnostics.HasError() {
		return
	}
	switch {
	case !model.OrganizationID.IsNull() && !model.OrganizationID.IsUnknown() && model.ServiceAccountProjectID.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("service_account_project_id"), "Missing service_account_project_id", "An organization needs the project that hosts the service account. Set service_account_project_id.")
	case !model.ProjectID.IsNull() && !model.ProjectID.IsUnknown() && !model.ServiceAccountProjectID.IsNull() && !model.ServiceAccountProjectID.IsUnknown() && model.ProjectID != model.ServiceAccountProjectID:
		resp.Diagnostics.AddAttributeError(path.Root("service_account_project_id"), "The service account project must be the project", "With project_id the service account lives in the project itself. Leave service_account_project_id out or set it to project_id.")
	}
}

func (d *gcpOnboardingDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var model gcpOnboardingModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &model)...); resp.Diagnostics.HasError() {
		return
	}
	params := apigen.GetGcpOnboardingParams{
		ProjectID:               knownString(model.ProjectID),
		OrganizationID:          knownString(model.OrganizationID),
		ServiceAccountProjectID: knownString(model.ServiceAccountProjectID),
		Variant:                 knownString(model.Variant),
	}
	values, err := d.data.Client.GetGcpOnboarding(ctx, params)
	if err != nil {
		gcpDeploymentErrors().addReadError(&resp.Diagnostics, "Reading the GCP onboarding values failed", err)
		return
	}
	model.fillFrom(*values)
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

func (m *gcpOnboardingModel) fillFrom(values apigen.GcpOnboarding) {
	m.DeploymentID = types.StringValue(values.DeploymentID)
	m.ExistingDeployment = existingDeployment(values.ExistingDeployment)
	m.SessionBinding = types.StringValue(values.SessionBinding)
	m.ServiceAccountID = types.StringValue(values.ServiceAccountID)
	m.ServiceAccountEmail = types.StringValue(values.ServiceAccountEmail)
	m.ActPrincipal = types.StringValue(values.ActPrincipal)
	m.WorkloadIdentityPool = types.StringValue(values.WorkloadIdentityPool)
	m.WorkloadIdentityProvider = types.StringValue(values.WorkloadIdentityProvider)
	m.PredefinedRoles = typedStrings(values.PredefinedRoles)
	m.CustomRolePermissions = typedStrings(values.CustomRolePermissions)
	m.ModuleSource = types.StringPointerValue(values.ModuleSource)
	m.ModuleVersion = types.StringPointerValue(values.ModuleVersion)
	m.ModuleSha256 = types.StringPointerValue(values.ModuleSha256)
	m.PermissionsHash = types.StringPointerValue(values.PermissionsHash)
	m.DeploymentVersion = types.StringPointerValue(values.DeploymentVersion)
	m.ModuleVersions = moduleVersions(values.ModuleVersions)
}
