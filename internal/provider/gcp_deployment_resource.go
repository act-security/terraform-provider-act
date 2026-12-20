package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/act-security/terraform-provider-act/internal/apigen"
	"github.com/act-security/terraform-provider-act/internal/client"
)

const (
	defaultGcpDeploymentTimeout = 9 * time.Minute
	gcpProjectImport            = "project"
	gcpOrganizationImport       = "organization"
)

var (
	gcpRegionPattern     = regexp.MustCompile(`^[a-z]+-[a-z]+\d+$`)
	gcpAdminLogsTypes    = map[string]attr.Type{"logs_project": types.StringType, "logs_region": types.StringType}
	gcpEmptyGroupTypes   = map[string]attr.Type{}
	gcpGroupsTypes       = map[string]attr.Type{gcpAccessMap: types.ObjectType{AttrTypes: gcpEmptyGroupTypes}, gcpAdminActivityLogs: types.ObjectType{AttrTypes: gcpAdminLogsTypes}, gcpDataAccessLogs: types.ObjectType{AttrTypes: gcpEmptyGroupTypes}}
	gcpGroupStatusTypes  = map[string]attr.Type{"key": types.StringType, "on": types.BoolType, "status": types.StringType}
	gcpUnsettledStatuses = []string{string(apigen.PermissionGroupStatusGranted), string(apigen.PermissionGroupStatusCantCheck), string(apigen.PermissionGroupStatusTurnedOff)}
)

type gcpDeploymentModel struct {
	ID                       types.String   `tfsdk:"id"`
	DeploymentID             types.String   `tfsdk:"deployment_id"`
	ProjectID                types.String   `tfsdk:"project_id"`
	OrganizationID           types.String   `tfsdk:"organization_id"`
	ServiceAccountProjectID  types.String   `tfsdk:"service_account_project_id"`
	ServiceAccountEmail      types.String   `tfsdk:"service_account_email"`
	Name                     types.String   `tfsdk:"name"`
	Tags                     types.Map      `tfsdk:"tags"`
	DeploymentMethod         types.String   `tfsdk:"deployment_method"`
	DeletionProtection       types.Bool     `tfsdk:"deletion_protection"`
	ReverifyOnFailure        types.Bool     `tfsdk:"reverify_on_failure"`
	PermissionGroups         types.Object   `tfsdk:"permission_groups"`
	Status                   types.String   `tfsdk:"status"`
	ErrorCode                types.String   `tfsdk:"error_code"`
	ErrorMessage             types.String   `tfsdk:"error_message"`
	UpdateAvailable          types.Bool     `tfsdk:"update_available"`
	DeployedVersion          types.String   `tfsdk:"deployed_version"`
	CreatedAt                types.String   `tfsdk:"created_at"`
	ConsoleURL               types.String   `tfsdk:"console_url"`
	CreatedVia               types.String   `tfsdk:"created_via"`
	SessionBinding           types.String   `tfsdk:"session_binding"`
	WorkloadIdentityProvider types.String   `tfsdk:"workload_identity_provider"`
	ActPrincipal             types.String   `tfsdk:"act_principal"`
	PermissionGroupStatuses  types.List     `tfsdk:"permission_group_statuses"`
	Timeouts                 timeouts.Value `tfsdk:"timeouts"`
}

type gcpGroupStatusModel struct {
	Key    types.String `tfsdk:"key"`
	On     types.Bool   `tfsdk:"on"`
	Status types.String `tfsdk:"status"`
}

var (
	_ resource.ResourceWithConfigure      = (*gcpDeploymentResource)(nil)
	_ resource.ResourceWithImportState    = (*gcpDeploymentResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*gcpDeploymentResource)(nil)
	_ resource.ResourceWithValidateConfig = (*gcpDeploymentResource)(nil)
)

type gcpDeploymentResource struct {
	data *ProviderData
}

func NewGcpDeploymentResource() resource.Resource {
	return &gcpDeploymentResource{}
}

func (r *gcpDeploymentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gcp_deployment"
}

func (r *gcpDeploymentResource) typeName() string {
	return "act_gcp_deployment"
}

func (r *gcpDeploymentResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "**Preview.** Connects one GCP project or organization to Act through workload identity federation. Act impersonates a service account in `service_account_project_id` through its workload identity pool and checks that it can, before it stores anything. Admin Activity logs, which feed Act's audit-log source, are the `admin_activity_logs` permission group of an organization deployment. The preview needs the `public-api-preview-operations--enabled` flag on the tenant.",
		Attributes:          gcpDeploymentAttributes(),
		Blocks: map[string]schema.Block{
			"timeouts": timeouts.Block(ctx, timeouts.Opts{Create: true, Update: true}),
		},
	}
}

func gcpDeploymentAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id": schema.StringAttribute{
			MarkdownDescription: "The deployment ID, equal to `deployment_id`.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"deployment_id": schema.StringAttribute{
			MarkdownDescription: "The deployment ID Act issued for this target, from `data.act_gcp_onboarding_parameters`. Act rejects any other value. Changing it replaces the deployment.",
			Required:            true,
			Validators:          []validator.String{stringvalidator.RegexMatches(uuidPattern, "must be a lowercase UUID")},
			PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
		},
		"project_id": schema.StringAttribute{
			MarkdownDescription: "The GCP project to connect. Set this or `organization_id`. Changing it replaces the deployment.",
			Optional:            true,
			Validators: []validator.String{
				stringvalidator.RegexMatches(gcpProjectPattern, gcpProjectMessage),
				stringvalidator.ExactlyOneOf(path.MatchRoot("organization_id")),
			},
			PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
		},
		"organization_id": schema.StringAttribute{
			MarkdownDescription: "The GCP organization to connect, its numeric ID, covering every project under it. Set this or `project_id`. Changing it replaces the deployment.",
			Optional:            true,
			Validators:          []validator.String{stringvalidator.RegexMatches(gcpOrganizationPattern, gcpOrganizationMessage)},
			PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
		},
		"service_account_project_id": schema.StringAttribute{
			MarkdownDescription: "The project that hosts the service account Act impersonates. Required with `organization_id`. With `project_id` it is the project itself. Changing it replaces the deployment.",
			Optional:            true,
			Computed:            true,
			Validators:          []validator.String{stringvalidator.RegexMatches(gcpProjectPattern, gcpProjectMessage)},
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()},
		},
		"service_account_email": schema.StringAttribute{
			MarkdownDescription: "The email of the service account Act impersonates. Pass `service_account_email` from the Act module: it depends on the IAM bindings, so Terraform creates them first. The provider never sends it. Act derives the account from `deployment_id` and `service_account_project_id`, and the provider fails before it creates anything when this value differs from what Act expects. Act reports it only once it verifies the deployment, so until then the provider keeps the configured value.",
			Required:            true,
		},
		"name": schema.StringAttribute{
			MarkdownDescription: "The name Act shows for the deployment, 1 to 64 characters. Act picks one when you leave it out. Changing it updates the deployment in place.",
			Optional:            true,
			Computed:            true,
			Validators:          []validator.String{stringvalidator.LengthBetween(1, maxDeploymentNameLength)},
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"tags": schema.MapAttribute{
			MarkdownDescription: "Act tags for the deployment, at most 50. They are not GCP labels.",
			ElementType:         types.StringType,
			Optional:            true,
			Validators: []validator.Map{
				mapvalidator.SizeAtMost(maxDeploymentTags),
				mapvalidator.KeysAre(stringvalidator.LengthBetween(1, maxTagKeyLength)),
				mapvalidator.ValueStringsAre(stringvalidator.LengthAtMost(maxTagValueLength)),
			},
		},
		"deployment_method": schema.StringAttribute{
			MarkdownDescription: "How the IAM bindings were made: `terraform` (default) or `cli`. Changing it updates the deployment in place. When you import a deployment set up another way, set its method.",
			Optional:            true,
			Computed:            true,
			Default:             stringdefault.StaticString(string(apigen.GcpDeploymentMethodTerraform)),
			Validators:          []validator.String{stringvalidator.OneOf(string(apigen.GcpDeploymentMethodTerraform), string(apigen.GcpDeploymentMethodCli))},
		},
		"deletion_protection": schema.BoolAttribute{
			MarkdownDescription: "When true, Act refuses to delete the deployment and a plan that destroys it fails. The provider has no default: it sends the value only when you set it, and otherwise shows what Act stores. Leaving it out of a configuration that set it keeps the stored value.",
			Optional:            true,
			Computed:            true,
			PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
		},
		"reverify_on_failure": schema.BoolAttribute{
			MarkdownDescription: "When the deployment is `failed`, plan a verification so the next apply makes it active again once the IAM bindings are fixed. Defaults to `true`. Only the provider uses it.",
			Optional:            true,
			Computed:            true,
			Default:             booldefault.StaticBool(true),
		},
		gcpPermissionGroups: schema.SingleNestedAttribute{
			MarkdownDescription: "The permission groups to turn on, in the shape of `permission_groups` of the Act module. Act always grants `access_map`. Leave this out for `access_map` alone, which is all a project deployment offers. An organization deployment sends every group explicitly, so a group left out here is off in Act. Pass the same value to the Act module so it grants the same permissions. A group Act reports `on` is part of the state, so a group someone turns on in the console shows as a change.",
			Optional:            true,
			Attributes: map[string]schema.Attribute{
				gcpAccessMap: schema.SingleNestedAttribute{
					MarkdownDescription: "Maps who can reach what in the project or organization. Always on: Act grants it whether or not you set it, so setting `access_map = {}` only lets you pass one `permission_groups` value to the Act module as well.",
					Optional:            true,
					Attributes:          map[string]schema.Attribute{},
				},
				gcpAdminActivityLogs: schema.SingleNestedAttribute{
					MarkdownDescription: "Reads Admin Activity audit logs of the organization through a Pub/Sub source, which Act registers when it verifies the deployment. Organization only.",
					Optional:            true,
					Attributes: map[string]schema.Attribute{
						"logs_project": schema.StringAttribute{
							MarkdownDescription: "The project that holds the log sink's Pub/Sub topic. Act reports no group details, so the provider keeps the configured value.",
							Optional:            true,
							Validators:          []validator.String{stringvalidator.RegexMatches(gcpProjectPattern, gcpProjectMessage)},
						},
						"logs_region": schema.StringAttribute{
							MarkdownDescription: "The region of the log sink's Pub/Sub topic, for example `us-central1`. Act reports no group details, so the provider keeps the configured value.",
							Optional:            true,
							Validators:          []validator.String{stringvalidator.RegexMatches(gcpRegionPattern, "must be a GCP region such as us-central1")},
						},
					},
				},
				gcpDataAccessLogs: schema.SingleNestedAttribute{
					MarkdownDescription: "Reads Data Access audit logs. Needs `admin_activity_logs`. Organization only.",
					Optional:            true,
					Attributes:          map[string]schema.Attribute{},
				},
			},
		},
		"status": schema.StringAttribute{
			MarkdownDescription: "`active` when Act can impersonate the service account, `failed` when it cannot.",
			Computed:            true,
		},
		"error_code":    schema.StringAttribute{MarkdownDescription: "Why the deployment failed. Null unless failed.", Computed: true},
		"error_message": schema.StringAttribute{MarkdownDescription: "What Act saw when the deployment failed. Null unless failed.", Computed: true},
		"update_available": schema.BoolAttribute{
			MarkdownDescription: "True when the IAM bindings are older than the version Act recommends.",
			Computed:            true,
		},
		"deployed_version": schema.StringAttribute{MarkdownDescription: "The version Act detected.", Computed: true},
		"created_at": schema.StringAttribute{
			MarkdownDescription: "When the deployment was created, in RFC 3339.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"console_url": schema.StringAttribute{
			MarkdownDescription: "The deployment's page in the Act console. Null when Act does not report one.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"created_via": schema.StringAttribute{
			MarkdownDescription: "`ui` or `api`. Null when Act does not know.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"session_binding": schema.StringAttribute{
			MarkdownDescription: "The session name the workload identity pool admits for this deployment. Null for a deployment created before Act recorded it.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"workload_identity_provider": schema.StringAttribute{
			MarkdownDescription: "The workload identity provider Act federates through. Null for a deployment created before Act recorded it.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"act_principal": schema.StringAttribute{
			MarkdownDescription: "The principal the service account trusts through workload identity federation. Null for a deployment created before Act recorded it.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"permission_group_statuses": schema.ListNestedAttribute{
			MarkdownDescription: "Each permission group with whether it is on and what Act sees: `granted`, `cant_check`, `turned_off`, or the reason a chosen group is not granted. Null when the tenant lacks the preview.",
			Computed:            true,
			NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"key":    schema.StringAttribute{MarkdownDescription: "The group: `access_map`, `admin_activity_logs`, `data_access_logs` or `workspace_directory`.", Computed: true},
				"on":     schema.BoolAttribute{MarkdownDescription: "Whether the group is on.", Computed: true},
				"status": schema.StringAttribute{MarkdownDescription: "What Act sees for the group.", Computed: true},
			}},
		},
	}
}

func (r *gcpDeploymentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(*ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", "The provider passed data of an unexpected type.")
		return
	}
	r.data = data
}

func (r *gcpDeploymentResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var model gcpDeploymentModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &model)...); resp.Diagnostics.HasError() {
		return
	}
	diags := &resp.Diagnostics
	switch {
	case !model.OrganizationID.IsNull() && !model.OrganizationID.IsUnknown() && model.ServiceAccountProjectID.IsNull():
		diags.AddAttributeError(path.Root("service_account_project_id"), "Missing service_account_project_id", "An organization deployment needs the project that hosts the service account. Set service_account_project_id.")
	case !model.ProjectID.IsNull() && !model.ProjectID.IsUnknown() && !model.ServiceAccountProjectID.IsNull() && !model.ServiceAccountProjectID.IsUnknown() && model.ProjectID != model.ServiceAccountProjectID:
		diags.AddAttributeError(path.Root("service_account_project_id"), "The service account project must be the project", "With project_id the service account lives in the project itself. Leave service_account_project_id out or set it to project_id.")
	}
	groups := readGcpGroups(model.PermissionGroups)
	if !groups.known {
		return
	}
	if !model.ProjectID.IsNull() && !model.ProjectID.IsUnknown() {
		for _, key := range groups.set {
			diags.AddAttributeError(path.Root(gcpPermissionGroups).AtName(key), "A project deployment offers only access_map", fmt.Sprintf("%s is available for an organization deployment only. Leave permission_groups out for a project: Act always grants access_map.", key))
		}
	}
	if groups.dataAccess && !groups.adminActivity {
		diags.AddAttributeError(path.Root(gcpPermissionGroups).AtName(gcpDataAccessLogs), "data_access_logs needs admin_activity_logs", "Act reads Data Access logs through the Admin Activity log sink. Set admin_activity_logs as well.")
	}
}

type gcpGroups struct {
	known         bool
	accessMap     bool
	adminActivity bool
	dataAccess    bool
	logsProject   types.String
	logsRegion    types.String
	set           []string
}

func readGcpGroups(groups types.Object) gcpGroups {
	read := gcpGroups{known: !groups.IsNull() && !groups.IsUnknown(), logsProject: types.StringNull(), logsRegion: types.StringNull()}
	if !read.known {
		return read
	}
	attributes := groups.Attributes()
	if access, ok := attributes[gcpAccessMap].(types.Object); ok && !access.IsNull() {
		read.accessMap = true
	}
	if admin, ok := attributes[gcpAdminActivityLogs].(types.Object); ok && !admin.IsNull() {
		read.adminActivity = true
		read.set = append(read.set, gcpAdminActivityLogs)
		if project, ok := admin.Attributes()["logs_project"].(types.String); ok {
			read.logsProject = project
		}
		if region, ok := admin.Attributes()["logs_region"].(types.String); ok {
			read.logsRegion = region
		}
	}
	if data, ok := attributes[gcpDataAccessLogs].(types.Object); ok && !data.IsNull() {
		read.dataAccess = true
		read.set = append(read.set, gcpDataAccessLogs)
	}
	return read
}

func (r *gcpDeploymentResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if !req.State.Raw.IsNull() && req.Plan.Raw.IsNull() {
		r.planDestroy(ctx, req.State, &resp.Diagnostics)
	}
	if !req.Plan.Raw.IsNull() {
		r.planHost(ctx, req, resp)
	}
	if !req.State.Raw.IsNull() && !req.Plan.Raw.IsNull() {
		r.planUpdate(ctx, req, resp)
	}
	r.writeAccess().warnAtPlan(r.data, req, resp)
}

func (r *gcpDeploymentResource) planHost(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	diags := &resp.Diagnostics
	var next gcpDeploymentModel
	if diags.Append(req.Plan.Get(ctx, &next)...); diags.HasError() {
		return
	}
	if next.ServiceAccountProjectID.IsUnknown() && !next.ProjectID.IsNull() && !next.ProjectID.IsUnknown() {
		diags.Append(resp.Plan.SetAttribute(ctx, path.Root("service_account_project_id"), next.ProjectID)...)
	}
	if req.State.Raw.IsNull() {
		return
	}
	var prior gcpDeploymentModel
	if diags.Append(req.State.Get(ctx, &prior)...); diags.HasError() {
		return
	}
	if !replacesGcpDeployment(&next, &prior) && !next.ServiceAccountEmail.IsUnknown() && !prior.ServiceAccountEmail.IsNull() && !next.ServiceAccountEmail.Equal(prior.ServiceAccountEmail) {
		diags.AddAttributeError(path.Root("service_account_email"), "The service account email does not match Act's", fmt.Sprintf("Act derived the service account %s for this deployment, and service_account_email is %s. Act does not take the email from the configuration: pass service_account_email from an Act module that uses the same deployment_id and service_account_project_id.", prior.ServiceAccountEmail.ValueString(), next.ServiceAccountEmail.ValueString()))
	}
}

func (r *gcpDeploymentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.writeAccess().refuseAtApply(r.data, "creates", &resp.Diagnostics) {
		return
	}
	diags := &resp.Diagnostics
	var model gcpDeploymentModel
	if diags.Append(req.Plan.Get(ctx, &model)...); diags.HasError() {
		return
	}
	body := model.createBody(ctx, diags)
	ctx, cancel, ok := withGcpTimeout(ctx, model.Timeouts.Create, diags)
	if !ok || diags.HasError() {
		return
	}
	defer cancel()
	if !r.expectedByAct(ctx, &model, diags) {
		return
	}
	result, outcome, err := r.createVerified(ctx, body)
	if err != nil {
		r.errors().addWriteError(diags, writeFailure{action: createAction, target: model.targetLabel(), outcome: outcome, err: err})
		return
	}
	r.store(ctx, gcpStored{model: &model, result: result, state: &resp.State, private: resp.Private, diags: diags})
	diags.AddWarning("Act verified "+gcpWording.access, proofOfLife(connectionReport{target: model.targetLabel(), consoleURL: result.Deployment.ConsoleURL, outcome: outcome, wording: gcpWording}))
	r.warnGroups(&model, diags)
}

func (r *gcpDeploymentResource) expectedByAct(ctx context.Context, model *gcpDeploymentModel, diags *diag.Diagnostics) bool {
	params := apigen.GetGcpOnboardingParams{ProjectID: knownString(model.ProjectID), OrganizationID: knownString(model.OrganizationID)}
	if params.OrganizationID != nil {
		params.ServiceAccountProjectID = knownString(model.ServiceAccountProjectID)
	}
	expected, err := r.data.Client.GetGcpOnboarding(ctx, params)
	if err != nil {
		r.errors().addReadError(diags, "Could not read what Act expects of the "+gcpDeploymentTitle+" deployment", err)
		return false
	}
	if expected.DeploymentID != model.DeploymentID.ValueString() || expected.ServiceAccountEmail == model.ServiceAccountEmail.ValueString() {
		return true
	}
	diags.AddAttributeError(
		path.Root("service_account_email"),
		"The service account email does not match Act's",
		fmt.Sprintf("Act derives the service account %s for %s, and service_account_email is %s. Nothing was sent to Act. Pass service_account_email from an Act module that uses deployment_id %s and service_account_project_id %s.", expected.ServiceAccountEmail, model.targetLabel(), model.ServiceAccountEmail.ValueString(), expected.DeploymentID, model.ServiceAccountProjectID.ValueString()),
	)
	return false
}

func (r *gcpDeploymentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	diags := &resp.Diagnostics
	var model gcpDeploymentModel
	if diags.Append(req.State.Get(ctx, &model)...); diags.HasError() {
		return
	}
	result, err := r.data.Client.GetGcpDeployment(ctx, model.ID.ValueString())
	switch {
	case err != nil:
		r.errors().addReadError(diags, "Reading the "+gcpDeploymentTitle+" deployment failed", err)
	case result == nil:
		resp.State.RemoveResource(ctx)
	default:
		if model.ReverifyOnFailure.IsNull() {
			model.ReverifyOnFailure = types.BoolValue(true)
		}
		r.store(ctx, gcpStored{model: &model, result: result, state: &resp.State, private: resp.Private, diags: diags, quiet: true})
		r.reportStatus(&model, diags)
	}
}

func (r *gcpDeploymentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.writeAccess().refuseAtApply(r.data, "changes", &resp.Diagnostics) {
		return
	}
	diags := &resp.Diagnostics
	var next, prior gcpDeploymentModel
	diags.Append(req.Plan.Get(ctx, &next)...)
	if diags.Append(req.State.Get(ctx, &prior)...); diags.HasError() {
		return
	}
	ctx, cancel, ok := withGcpTimeout(ctx, next.Timeouts.Update, diags)
	if !ok {
		return
	}
	defer cancel()
	write := &deploymentWriter[apigen.GcpDeployment]{
		cloud:     r.cloud(),
		target:    next.targetLabel(),
		unchanged: r.unchangedSince(&prior, diags),
		ref:       client.DeploymentRef{ID: prior.ID.ValueString(), ETag: privateString(ctx, req.Private, privateETag)},
		diags:     diags,
	}
	if !write.runAll(ctx, r.updateSteps(ctx, &next, &prior, diags)) {
		return
	}
	if result, ok := write.latest(ctx); ok {
		r.store(ctx, gcpStored{model: &next, result: result, state: &resp.State, private: resp.Private, diags: diags})
		r.reportStatus(&next, diags)
	}
}

func (r *gcpDeploymentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.writeAccess().refuseAtApply(r.data, "destroys", &resp.Diagnostics) {
		return
	}
	diags := &resp.Diagnostics
	var model gcpDeploymentModel
	if diags.Append(req.State.Get(ctx, &model)...); diags.HasError() {
		return
	}
	ref := client.DeploymentRef{ID: model.ID.ValueString(), ETag: privateString(ctx, req.Private, privateETag)}
	cleanup, err := r.disconnect(ctx, ref)
	if err != nil {
		r.errors().addDeleteError(ref.ID, err, diags)
		return
	}
	reportCleanup(cleanupReport{summary: "Act disconnected " + model.targetLabel(), done: disconnectedDeployment, side: gcpWording.side, items: cleanup}, diags)
}

func (r *gcpDeploymentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, ok := r.resolveImportID(ctx, strings.TrimSpace(req.ID), &resp.Diagnostics)
	if ok {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	}
}

func (r *gcpDeploymentResource) disconnect(ctx context.Context, ref client.DeploymentRef) ([]apigen.CleanupItem, error) {
	cleanup, err := r.data.Client.DeleteGcpDeployment(ctx, ref)
	if !client.IsStatus(err, http.StatusPreconditionFailed) {
		return cleanup, err
	}
	fresh, err := r.data.Client.GetGcpDeployment(ctx, ref.ID)
	if err != nil || fresh == nil {
		return nil, err
	}
	ref.ETag = fresh.ETag
	return r.data.Client.DeleteGcpDeployment(ctx, ref)
}

func (r *gcpDeploymentResource) errors() deploymentErrors {
	return gcpDeploymentErrors()
}

func (r *gcpDeploymentResource) cloud() deploymentCloud[apigen.GcpDeployment] {
	return deploymentCloud[apigen.GcpDeployment]{
		errors:     r.errors(),
		policy:     &gcpVerification,
		get:        r.data.Client.GetGcpDeployment,
		consoleURL: func(item apigen.GcpDeployment) *string { return item.ConsoleURL },
		active:     func(item apigen.GcpDeployment) bool { return item.Status == apigen.DeploymentStatusActive },
	}
}

func (r *gcpDeploymentResource) writeAccess() writeAccess {
	return writeAccess{scope: deploymentsWriteScope, typeName: r.typeName()}
}

func withGcpTimeout(ctx context.Context, read func(context.Context, time.Duration) (time.Duration, diag.Diagnostics), diags *diag.Diagnostics) (context.Context, context.CancelFunc, bool) {
	timeout, timeoutDiags := read(ctx, defaultGcpDeploymentTimeout)
	if diags.Append(timeoutDiags...); diags.HasError() {
		return ctx, func() {}, false
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	return bounded, cancel, true
}

func (r *gcpDeploymentResource) planDestroy(ctx context.Context, state tfsdk.State, diags *diag.Diagnostics) {
	var prior gcpDeploymentModel
	if diags.Append(state.Get(ctx, &prior)...); diags.HasError() {
		return
	}
	if prior.DeletionProtection.ValueBool() {
		r.errors().refuseProtectedDestroy(prior.ID.ValueString(), diags)
	}
}

func (r *gcpDeploymentResource) planUpdate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	diags := &resp.Diagnostics
	var next, prior gcpDeploymentModel
	diags.Append(resp.Plan.Get(ctx, &next)...)
	if diags.Append(req.State.Get(ctx, &prior)...); diags.HasError() {
		return
	}
	if replacesGcpDeployment(&next, &prior) && prior.DeletionProtection.ValueBool() {
		r.errors().refuseProtectedReplacement(prior.ID.ValueString(), diags)
		return
	}
	if !healsGcp(&next, &prior) {
		return
	}
	for _, attribute := range []string{"status", "error_code", "error_message"} {
		diags.Append(resp.Plan.SetAttribute(ctx, path.Root(attribute), types.StringUnknown())...)
	}
	diags.Append(resp.Plan.SetAttribute(ctx, path.Root("permission_group_statuses"), types.ListUnknown(types.ObjectType{AttrTypes: gcpGroupStatusTypes}))...)
}

func replacesGcpDeployment(next, prior *gcpDeploymentModel) bool {
	return changedValue(next.DeploymentID, prior.DeploymentID) ||
		changedValue(next.ProjectID, prior.ProjectID) ||
		changedValue(next.OrganizationID, prior.OrganizationID) ||
		changedValue(next.ServiceAccountProjectID, prior.ServiceAccountProjectID)
}

func healsGcp(next, prior *gcpDeploymentModel) bool {
	return prior.Status.ValueString() == string(apigen.DeploymentStatusFailed) && next.ReverifyOnFailure.ValueBool()
}

func (r *gcpDeploymentResource) createVerified(ctx context.Context, body apigen.GcpDeploymentCreate) (*client.GcpDeploymentResult, verificationOutcome, error) {
	var result *client.GcpDeploymentResult
	outcome, err := gcpVerification.run(ctx, func(ctx context.Context) error {
		var callErr error
		result, callErr = r.data.Client.CreateGcpDeployment(ctx, client.DeploymentCreateRequest[apigen.GcpDeploymentCreate]{Body: body, IdempotencyKey: idempotencyKey()})
		return callErr
	})
	return result, outcome, err
}

func (r *gcpDeploymentResource) updateSteps(ctx context.Context, next, prior *gcpDeploymentModel, diags *diag.Diagnostics) []deploymentStep[apigen.GcpDeployment] {
	patch := next.patchFrom(ctx, prior, diags)
	return []deploymentStep[apigen.GcpDeployment]{
		{
			action: "update",
			needed: func(*client.GcpDeploymentResult) bool { return len(patch) > 0 },
			send: func(ctx context.Context, ref client.DeploymentRef) (*client.GcpDeploymentResult, error) {
				return r.data.Client.UpdateGcpDeployment(ctx, client.DeploymentUpdateRequest{DeploymentRef: ref, Patch: patch})
			},
		},
		{
			action: "verify",
			needed: func(last *client.GcpDeploymentResult) bool {
				return healsGcp(next, prior) && (last == nil || last.Deployment.Status == apigen.DeploymentStatusFailed)
			},
			send:     r.data.Client.VerifyGcpDeployment,
			announce: true,
		},
	}
}

func (r *gcpDeploymentResource) unchangedSince(prior *gcpDeploymentModel, diags *diag.Diagnostics) func(ctx context.Context, fresh apigen.GcpDeployment) bool {
	return func(ctx context.Context, fresh apigen.GcpDeployment) bool {
		remote := *prior
		remote.writeFrom(ctx, fresh, diags)
		return remote.sameIntent(prior)
	}
}

type gcpStored struct {
	model   *gcpDeploymentModel
	result  *client.GcpDeploymentResult
	state   *tfsdk.State
	private privateSetter
	diags   *diag.Diagnostics
	quiet   bool
}

func (r *gcpDeploymentResource) store(ctx context.Context, s gcpStored) {
	s.model.writeFrom(ctx, s.result.Deployment, s.diags)
	s.diags.Append(s.state.Set(ctx, s.model)...)
	setPrivate(ctx, s.private, privateETag, s.result.ETag, s.diags)
	if !s.quiet {
		addDeploymentWarnings(s.diags, s.result.Deployment.Warnings)
	}
}

func (r *gcpDeploymentResource) reportStatus(model *gcpDeploymentModel, diags *diag.Diagnostics) {
	if apigen.DeploymentStatus(model.Status.ValueString()) == apigen.DeploymentStatusFailed {
		r.warnFailing(model, diags)
	}
	r.warnGroups(model, diags)
}

func (r *gcpDeploymentResource) warnFailing(model *gcpDeploymentModel, diags *diag.Diagnostics) {
	next := "The next apply asks Act to verify it again."
	if !model.ReverifyOnFailure.ValueBool() {
		next = "reverify_on_failure is false, so Terraform does not verify it again."
	}
	diags.AddWarning(
		"The "+gcpDeploymentTitle+" deployment is failing",
		fmt.Sprintf("Act cannot impersonate the service account of %s: %s %s. Fix its IAM bindings, for example by applying the configuration that creates them. %s", model.targetLabel(), model.ErrorCode.ValueString(), model.ErrorMessage.ValueString(), next),
	)
}

func (r *gcpDeploymentResource) warnGroups(model *gcpDeploymentModel, diags *diag.Diagnostics) {
	for _, group := range model.groupStatuses() {
		if group.On.ValueBool() && !slices.Contains(gcpUnsettledStatuses, group.Status.ValueString()) {
			diags.AddWarning(
				"Permission group "+group.Key.ValueString()+" is not granted",
				fmt.Sprintf("%s has the group on, and Act reports it as %s. Apply the Act module with the same permission_groups so the group's permissions exist in GCP, then refresh.", model.targetLabel(), group.Status.ValueString()),
			)
		}
	}
}

func (r *gcpDeploymentResource) resolveImportID(ctx context.Context, id string, diags *diag.Diagnostics) (string, bool) {
	if uuidPattern.MatchString(id) {
		return id, true
	}
	lookup, ok := gcpImportLookup(id)
	if !ok {
		diags.AddError("Invalid import ID", "Use the deployment ID (a lowercase UUID), project/<project-id> or organization/<organization-id>.")
		return "", false
	}
	return resolveImportByTarget(ctx, r.data.Client, lookup, diags)
}

func gcpImportLookup(id string) (importLookup, bool) {
	kind, target, _ := strings.Cut(id, "/")
	switch {
	case kind == gcpProjectImport && gcpProjectPattern.MatchString(target):
		return importLookup{cloud: apigen.CloudGcp, scope: apigen.DeploymentScopeProject, target: target, label: "GCP project"}, true
	case kind == gcpOrganizationImport && gcpOrganizationPattern.MatchString(target):
		return importLookup{cloud: apigen.CloudGcp, scope: apigen.DeploymentScopeOrganization, target: target, label: "GCP organization"}, true
	default:
		return importLookup{}, false
	}
}

func (m *gcpDeploymentModel) isOrganization() bool {
	return !m.OrganizationID.IsNull()
}

func (m *gcpDeploymentModel) targetLabel() string {
	if m.isOrganization() {
		return "GCP organization " + m.OrganizationID.ValueString()
	}
	return "GCP project " + m.ProjectID.ValueString()
}

func (m *gcpDeploymentModel) groupStatuses() []gcpGroupStatusModel {
	var statuses []gcpGroupStatusModel
	if m.PermissionGroupStatuses.IsNull() || m.PermissionGroupStatuses.IsUnknown() {
		return statuses
	}
	_ = m.PermissionGroupStatuses.ElementsAs(context.Background(), &statuses, false)
	return statuses
}

func (m *gcpDeploymentModel) groupsInput() map[string]any {
	if !m.isOrganization() {
		return nil
	}
	groups := readGcpGroups(m.PermissionGroups)
	admin := map[string]any{"on": groups.adminActivity}
	details := map[string]any{}
	if value := knownString(groups.logsProject); groups.adminActivity && value != nil {
		details["logProjectId"] = *value
	}
	if value := knownString(groups.logsRegion); groups.adminActivity && value != nil {
		details["region"] = *value
	}
	if len(details) > 0 {
		admin["details"] = details
	}
	return map[string]any{
		gcpAdminActivityLogs:  admin,
		gcpDataAccessLogs:     map[string]any{"on": groups.dataAccess},
		gcpWorkspaceDirectory: map[string]any{"on": false},
	}
}

func (m *gcpDeploymentModel) createBody(ctx context.Context, diags *diag.Diagnostics) apigen.GcpDeploymentCreate {
	body := apigen.GcpDeploymentCreate{
		DeploymentID:       m.DeploymentID.ValueString(),
		ProjectID:          knownString(m.ProjectID),
		OrganizationID:     knownString(m.OrganizationID),
		Name:               knownString(m.Name),
		Tags:               stringMap(ctx, m.Tags, diags),
		DeletionProtection: knownBool(m.DeletionProtection),
	}
	if m.isOrganization() {
		body.ServiceAccountProjectID = knownString(m.ServiceAccountProjectID)
	}
	if method := knownString(m.DeploymentMethod); method != nil {
		value := apigen.GcpDeploymentMethod(*method)
		body.DeploymentMethod = &value
	}
	if input := m.groupsInput(); input != nil {
		raw, err := json.Marshal(input)
		var groups apigen.GcpPermissionGroupsInput
		if err == nil {
			err = json.Unmarshal(raw, &groups)
		}
		if err != nil {
			diags.AddError("Could not build the permission groups", err.Error())
			return body
		}
		body.Groups = &groups
	}
	return body
}

func (m *gcpDeploymentModel) patchFrom(ctx context.Context, prior *gcpDeploymentModel, diags *diag.Diagnostics) client.DeploymentPatch {
	patch := client.DeploymentPatch{}
	if !m.Name.IsUnknown() && !m.Name.Equal(prior.Name) {
		patch["name"] = m.Name.ValueString()
	}
	if !m.Tags.Equal(prior.Tags) {
		tags := map[string]string{}
		if values := stringMap(ctx, m.Tags, diags); values != nil {
			tags = *values
		}
		patch["tags"] = tags
	}
	if !m.DeploymentMethod.IsUnknown() && !m.DeploymentMethod.Equal(prior.DeploymentMethod) {
		patch["deploymentMethod"] = m.DeploymentMethod.ValueString()
	}
	if !m.DeletionProtection.IsUnknown() && !m.DeletionProtection.Equal(prior.DeletionProtection) {
		patch["deletionProtection"] = m.DeletionProtection.ValueBool()
	}
	if !m.PermissionGroups.Equal(prior.PermissionGroups) {
		if input := m.groupsInput(); input != nil {
			patch["groups"] = input
		}
	}
	return patch
}

func (m *gcpDeploymentModel) writeFrom(ctx context.Context, item apigen.GcpDeployment, diags *diag.Diagnostics) {
	m.ID = types.StringValue(item.ID)
	m.DeploymentID = types.StringValue(item.ID)
	m.ProjectID = types.StringPointerValue(item.ProjectID)
	m.OrganizationID = types.StringPointerValue(item.OrganizationID)
	if item.ServiceAccountProjectID != nil {
		m.ServiceAccountProjectID = types.StringValue(*item.ServiceAccountProjectID)
	}
	if item.ServiceAccountEmail != nil {
		m.ServiceAccountEmail = types.StringValue(*item.ServiceAccountEmail)
	}
	m.Name = types.StringValue(item.Name)
	m.Tags = nullableStringMap(ctx, mapWithPrior{values: item.Tags, prior: m.Tags}, diags)
	m.DeploymentMethod = types.StringValue(string(item.DeploymentMethod))
	m.DeletionProtection = types.BoolValue(item.DeletionProtection)
	m.PermissionGroups = groupsFromAct(item.PermissionGroups, m.PermissionGroups)
	m.PermissionGroupStatuses = groupStatusesFromAct(item.PermissionGroups, diags)
	m.Status = types.StringValue(string(item.Status))
	m.ErrorCode = types.StringPointerValue(item.ErrorCode)
	m.ErrorMessage = types.StringPointerValue(item.ErrorMessage)
	m.UpdateAvailable = types.BoolValue(item.UpdateAvailable)
	m.DeployedVersion = types.StringPointerValue(item.DeployedVersion)
	m.CreatedAt = types.StringValue(item.CreatedAt.UTC().Format(time.RFC3339))
	m.ConsoleURL = types.StringPointerValue(item.ConsoleURL)
	m.CreatedVia = types.StringNull()
	if item.CreatedVia != nil {
		m.CreatedVia = types.StringValue(string(*item.CreatedVia))
	}
	m.SessionBinding = types.StringPointerValue(item.SessionBinding)
	m.WorkloadIdentityProvider = types.StringPointerValue(item.WorkloadIdentityProvider)
	m.ActPrincipal = types.StringPointerValue(item.ActPrincipal)
}

func groupsFromAct(statuses *[]apigen.GcpPermissionGroupStatus, prior types.Object) types.Object {
	if statuses == nil {
		return prior
	}
	on := map[apigen.GcpPermissionGroupStatusKey]bool{}
	for _, status := range *statuses {
		on[status.Key] = status.On
	}
	kept := readGcpGroups(prior)
	admin, data := on[apigen.GcpPermissionGroupStatusKeyAdminActivityLogs], on[apigen.GcpPermissionGroupStatusKeyDataAccessLogs]
	if !admin && !data && !kept.accessMap {
		return types.ObjectNull(gcpGroupsTypes)
	}
	attributes := map[string]attr.Value{
		gcpAccessMap:         types.ObjectNull(gcpEmptyGroupTypes),
		gcpAdminActivityLogs: types.ObjectNull(gcpAdminLogsTypes),
		gcpDataAccessLogs:    types.ObjectNull(gcpEmptyGroupTypes),
	}
	if kept.accessMap {
		attributes[gcpAccessMap] = types.ObjectValueMust(gcpEmptyGroupTypes, map[string]attr.Value{})
	}
	if admin {
		attributes[gcpAdminActivityLogs] = types.ObjectValueMust(gcpAdminLogsTypes, map[string]attr.Value{"logs_project": kept.logsProject, "logs_region": kept.logsRegion})
	}
	if data {
		attributes[gcpDataAccessLogs] = types.ObjectValueMust(gcpEmptyGroupTypes, map[string]attr.Value{})
	}
	return types.ObjectValueMust(gcpGroupsTypes, attributes)
}

func groupStatusesFromAct(statuses *[]apigen.GcpPermissionGroupStatus, diags *diag.Diagnostics) types.List {
	elementType := types.ObjectType{AttrTypes: gcpGroupStatusTypes}
	if statuses == nil {
		return types.ListNull(elementType)
	}
	models := make([]gcpGroupStatusModel, 0, len(*statuses))
	for _, status := range *statuses {
		models = append(models, gcpGroupStatusModel{Key: types.StringValue(string(status.Key)), On: types.BoolValue(status.On), Status: types.StringValue(string(status.Status))})
	}
	list, listDiags := types.ListValueFrom(context.Background(), elementType, models)
	diags.Append(listDiags...)
	return list
}

func (m *gcpDeploymentModel) sameIntent(other *gcpDeploymentModel) bool {
	return m.ProjectID.Equal(other.ProjectID) &&
		m.OrganizationID.Equal(other.OrganizationID) &&
		m.ServiceAccountProjectID.Equal(other.ServiceAccountProjectID) &&
		m.Name.Equal(other.Name) &&
		m.Tags.Equal(other.Tags) &&
		m.DeploymentMethod.Equal(other.DeploymentMethod) &&
		m.DeletionProtection.Equal(other.DeletionProtection) &&
		m.PermissionGroups.Equal(other.PermissionGroups)
}
