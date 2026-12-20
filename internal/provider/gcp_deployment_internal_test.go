package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/act-security/terraform-provider-act/internal/apigen"
	"github.com/act-security/terraform-provider-act/internal/client"
)

func TestGcpImportIDs(t *testing.T) {
	tests := []struct {
		id    string
		ok    bool
		scope string
	}{
		{id: "project/act-test-project", ok: true, scope: "project"},
		{id: "organization/123456789012", ok: true, scope: "organization"},
		{id: "project/BAD"},
		{id: "project/123456789012"},
		{id: "organization/act-test-project"},
		{id: "folder/123"},
		{id: "act-test-project"},
	}
	for _, tt := range tests {
		lookup, ok := gcpImportLookup(tt.id)
		if ok != tt.ok || (ok && string(lookup.scope) != tt.scope) {
			t.Errorf("%q: got %+v %t, want scope %q %t", tt.id, lookup, ok, tt.scope, tt.ok)
		}
	}
}

func TestGcpVerificationBudgetFitsTheDefaultTimeout(t *testing.T) {
	if gcpVerification.budget != 7*time.Minute || defaultGcpDeploymentTimeout != 9*time.Minute || gcpVerification.budget >= defaultGcpDeploymentTimeout {
		t.Fatalf("budget %s and default timeout %s, want 7m inside 9m", gcpVerification.budget, defaultGcpDeploymentTimeout)
	}
}

func TestGcpInvalidRequestsLandOnTheirAttributes(t *testing.T) {
	tests := map[string]path.Path{
		"deploymentId":                                    path.Root("deployment_id"),
		"serviceAccountProjectId":                         path.Root("service_account_project_id"),
		"groups.admin_activity_logs":                      path.Root("permission_groups").AtName("admin_activity_logs"),
		"groups.data_access_logs":                         path.Root("permission_groups").AtName("data_access_logs"),
		"groups.admin_activity_logs.details.region":       path.Root("permission_groups").AtName("admin_activity_logs").AtName("logs_region"),
		"groups.admin_activity_logs.details.logProjectId": path.Root("permission_groups").AtName("admin_activity_logs").AtName("logs_project"),
		"groups.workspace_directory":                      path.Root("permission_groups"),
	}
	for attribute, want := range tests {
		var diags diag.Diagnostics
		apiErr := &client.APIError{Status: 400, Code: "invalid_request", Details: map[string]any{"attribute": attribute, "reason": "not_available_for_scope"}}
		gcpDeploymentErrors().addWriteError(&diags, writeFailure{action: createAction, target: "GCP organization 1", err: apiErr})
		errs := diags.Errors()
		if len(errs) != 1 {
			t.Fatalf("%s: got %v, want one error", attribute, diags)
		}
		withPath, ok := errs[0].(diag.DiagnosticWithPath)
		if !ok || !withPath.Path().Equal(want) {
			t.Errorf("%s: error at %v, want %v", attribute, errs[0], want)
		}
	}
}

func TestGcpPlatformFailuresSayWhatToDo(t *testing.T) {
	tests := []struct {
		apiErr *client.APIError
		want   string
	}{
		{&client.APIError{Status: 403, Code: "feature_disabled"}, "public-api-preview-operations--enabled"},
		{&client.APIError{Status: 503, Code: "unavailable", Details: map[string]any{"reason": "gcp_onboarding_not_configured"}}, "no workload identity pool for GCP"},
	}
	for _, tt := range tests {
		var diags diag.Diagnostics
		gcpDeploymentErrors().addWriteError(&diags, writeFailure{action: createAction, err: tt.apiErr})
		if len(diags.Errors()) != 1 || !strings.Contains(diags.Errors()[0].Detail(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.apiErr.Code, diags, tt.want)
		}
	}
	var other diag.Diagnostics
	gcpDeploymentErrors().addReadError(&other, "Reading failed", &client.APIError{Status: 503, Code: "unavailable"})
	if strings.Contains(other.Errors()[0].Detail(), "workload identity pool") {
		t.Errorf("an unrelated 503 got the GCP explanation: %v", other)
	}
}

func TestGcpGroupWarningNamesEachChosenGroupThatIsNotGranted(t *testing.T) {
	ctx := context.Background()
	statuses, listDiags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: gcpGroupStatusTypes}, []gcpGroupStatusModel{
		{Key: types.StringValue("access_map"), On: types.BoolValue(true), Status: types.StringValue("granted")},
		{Key: types.StringValue("admin_activity_logs"), On: types.BoolValue(true), Status: types.StringValue("not_deployed")},
		{Key: types.StringValue("data_access_logs"), On: types.BoolValue(true), Status: types.StringValue("cant_check")},
		{Key: types.StringValue("workspace_directory"), On: types.BoolValue(false), Status: types.StringValue("turned_off")},
	})
	if listDiags.HasError() {
		t.Fatal(listDiags)
	}
	model := &gcpDeploymentModel{OrganizationID: types.StringValue("123456789012"), ProjectID: types.StringNull(), PermissionGroupStatuses: statuses}
	var diags diag.Diagnostics
	(&gcpDeploymentResource{}).warnGroups(model, &diags)
	if diags.WarningsCount() != 1 || !strings.Contains(diags.Warnings()[0].Summary(), "admin_activity_logs") || !strings.Contains(diags.Warnings()[0].Detail(), "not_deployed") {
		t.Fatalf("got %v, want one warning for admin_activity_logs", diags)
	}
}

func TestGcpGroupsKeepTheConfiguredShapeWhenActAgrees(t *testing.T) {
	statuses := func(admin, data bool) *[]apigen.GcpPermissionGroupStatus {
		return &[]apigen.GcpPermissionGroupStatus{
			{Key: apigen.GcpPermissionGroupStatusKeyAccessMap, On: true},
			{Key: apigen.GcpPermissionGroupStatusKeyAdminActivityLogs, On: admin},
			{Key: apigen.GcpPermissionGroupStatusKeyDataAccessLogs, On: data},
		}
	}
	nothing := types.ObjectNull(gcpGroupsTypes)
	if got := groupsFromAct(statuses(false, false), nothing); !got.IsNull() {
		t.Errorf("access_map alone with no configuration: got %v, want null", got)
	}
	if got := groupsFromAct(nil, nothing); !got.IsNull() {
		t.Errorf("a tenant without the preview: got %v, want the prior value", got)
	}
	configured := groupsFromAct(statuses(true, false), nothing)
	if groups := readGcpGroups(configured); !groups.adminActivity || groups.dataAccess || groups.accessMap {
		t.Errorf("admin logs on, nothing configured: got %+v", groups)
	}
}

func TestGcpSchemasHoldNoSecret(t *testing.T) {
	var resp resource.SchemaResponse
	(&gcpDeploymentResource{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	for name, attribute := range resp.Schema.Attributes {
		if attribute.IsSensitive() {
			t.Errorf("act_gcp_deployment.%s is sensitive, and nothing in a GCP deployment is a secret", name)
		}
	}
}
