package provider

import (
	"github.com/act-security/terraform-provider-act/internal/apigen"
	"github.com/act-security/terraform-provider-act/internal/client"
)

const (
	gcpDeploymentTitle         = "GCP"
	gcpOnboardingNotConfigured = "gcp_onboarding_not_configured"
	gcpAccessMap               = "access_map"
	gcpAdminActivityLogs       = "admin_activity_logs"
	gcpDataAccessLogs          = "data_access_logs"
	gcpWorkspaceDirectory      = "workspace_directory"
	gcpPermissionGroups        = "permission_groups"
)

func gcpDeploymentErrors() deploymentErrors {
	return deploymentErrors{
		title:      gcpDeploymentTitle,
		typeName:   "act_gcp_deployment",
		wording:    gcpWording,
		credential: wireAttribute{wire: "serviceAccountEmail", name: "service_account_email"},
		attributes: gcpWireAttributes,
		platform:   gcpPlatformDetail,
	}
}

func gcpPlatformDetail(apiErr *client.APIError) (string, bool) {
	switch {
	case apiErr.Code == string(apigen.ErrorEnvelopeErrorCodeFeatureDisabled):
		return "GCP deployments are a preview that Act enables per tenant, and this tenant does not have it yet. Ask Act to turn on the public-api-preview-operations--enabled flag for the tenant, then try again.", true
	case apiErr.Code == string(apigen.ErrorEnvelopeErrorCodeUnavailable) && apiErr.Detail("reason") == gcpOnboardingNotConfigured:
		return "This Act deployment has no workload identity pool for GCP yet, so no GCP deployment can be created here. Ask Act to configure it.", true
	default:
		return "", false
	}
}

var gcpWireAttributes = map[string]string{
	"deploymentId":                       "deployment_id",
	"projectId":                          "project_id",
	"organizationId":                     "organization_id",
	"serviceAccountProjectId":            "service_account_project_id",
	"deploymentMethod":                   "deployment_method",
	"name":                               "name",
	"tags":                               "tags",
	"deletionProtection":                 "deletion_protection",
	"groups":                             gcpPermissionGroups,
	"groups.access_map":                  gcpPermissionGroups,
	"groups.workspace_directory":         gcpPermissionGroups,
	"groups.admin_activity_logs":         gcpPermissionGroups + "." + gcpAdminActivityLogs,
	"groups.admin_activity_logs.details": gcpPermissionGroups + "." + gcpAdminActivityLogs,
	"groups.admin_activity_logs.on":      gcpPermissionGroups + "." + gcpAdminActivityLogs,
	"groups.admin_activity_logs.details.logProjectId": gcpPermissionGroups + "." + gcpAdminActivityLogs + ".logs_project",
	"groups.admin_activity_logs.details.region":       gcpPermissionGroups + "." + gcpAdminActivityLogs + ".logs_region",
	"groups.data_access_logs":                         gcpPermissionGroups + "." + gcpDataAccessLogs,
	"groups.data_access_logs.on":                      gcpPermissionGroups + "." + gcpDataAccessLogs,
}
