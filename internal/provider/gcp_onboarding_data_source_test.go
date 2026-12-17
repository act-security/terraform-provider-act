//go:build actinternal

package provider_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/act-security/terraform-provider-act/internal/fakeapi"
)

const (
	gcpAddress        = "act_gcp_deployment.this"
	gcpOnboarding     = "data.act_gcp_onboarding_parameters.this"
	gcpProject        = "act-test-project"
	gcpOtherProject   = "act-other-project"
	gcpHostProject    = "act-host-project"
	gcpOrganization   = "123456789012"
	gcpProjectTarget  = `project_id = "` + gcpProject + `"`
	gcpOrgTarget      = `organization_id = "` + gcpOrganization + `"` + "\n  " + `service_account_project_id = "` + gcpHostProject + `"`
	gcpDeniedByPolicy = "PERMISSION_DENIED"
)

func startGcpFake(t *testing.T, opts ...fakeapi.Option) *fakeapi.Servers {
	t.Helper()
	return startAzureFake(t, opts...)
}

func gcpStateChecks(address string, checks map[string]knownvalue.Check) []statecheck.StateCheck {
	var out []statecheck.StateCheck
	for name, check := range checks {
		out = append(out, statecheck.ExpectKnownValue(address, tfjsonpath.New(name), check))
	}
	return out
}

func TestGcpOnboardingNotConfiguredIsExplicit(t *testing.T) {
	unconfigured := fakeapi.ScriptResponse{Status: 503, Body: []byte(`{"error":{"code":"unavailable","message":"x","requestId":"r","retryable":false,"details":{"reason":"gcp_onboarding_not_configured"}}}`)}
	startGcpFake(t, fakeapi.WithScript(fakeapi.Script{
		"GET /v1/onboarding/gcp": {
			unconfigured, unconfigured, unconfigured, unconfigured,
		},
	}))

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config:      gcpOnboardingConfig(gcpProjectTarget),
			ExpectError: regexp.MustCompile(`(?s)no workload identity pool for GCP`),
		}},
	})
}

func gcpOnboardingConfig(target string) string {
	return requiredProviders + fmt.Sprintf(`
provider "act" {}

data "act_gcp_onboarding_parameters" "this" {
  %s
}
`, target)
}

func TestGcpOnboardingParametersForAProject(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config: gcpOnboardingConfig(gcpProjectTarget),
			ConfigStateChecks: gcpStateChecks(gcpOnboarding, map[string]knownvalue.Check{
				"deployment_id":              knownvalue.StringExact(id),
				"existing_deployment":        knownvalue.Null(),
				"session_binding":            knownvalue.StringExact(s.GcpSessionBinding(id)),
				"service_account_email":      knownvalue.StringExact(s.GcpServiceAccountEmail(id, gcpProject)),
				"act_principal":              knownvalue.StringExact(s.GcpActPrincipal(id)),
				"workload_identity_pool":     knownvalue.StringExact(fakeapi.GcpWorkloadIdentityPool),
				"workload_identity_provider": knownvalue.NotNull(),
				"predefined_roles":           knownvalue.ListSizeExact(2),
				"custom_role_permissions":    knownvalue.ListSizeExact(2),
				"module_source":              knownvalue.StringExact(fakeapi.GcpModuleSource),
				"module_version":             knownvalue.StringExact(fakeapi.ModuleVersion),
				"module_sha256":              knownvalue.Null(),
				"module_versions":            knownvalue.Null(),
			}),
		}},
	})
}

func TestGcpOnboardingParametersForAnOrganization(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpOrganizationDeploymentID(gcpOrganization)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: gcpOnboardingConfig(gcpOrgTarget),
				ConfigStateChecks: gcpStateChecks(gcpOnboarding, map[string]knownvalue.Check{
					"deployment_id":         knownvalue.StringExact(id),
					"service_account_email": knownvalue.StringExact(s.GcpServiceAccountEmail(id, gcpHostProject)),
				}),
			},
			{
				PreConfig: func() {
					s.SeedGcpDeployment(fakeapi.SeededGcpDeployment{OrganizationID: gcpOrganization, HostProject: gcpHostProject})
				},
				Config: gcpOnboardingConfig(gcpOrgTarget),
				ConfigStateChecks: gcpStateChecks(gcpOnboarding, map[string]knownvalue.Check{
					"existing_deployment": knownvalue.ObjectExact(map[string]knownvalue.Check{
						"id":          knownvalue.StringExact(id),
						"status":      knownvalue.StringExact("active"),
						"created_via": knownvalue.StringExact("ui"),
					}),
				}),
			},
		},
	})
}

func TestGcpOnboardingParametersBeforeModulesArePublished(t *testing.T) {
	s := startGcpFake(t)
	s.UnpublishModules()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config: gcpOnboardingConfig(gcpProjectTarget),
			ConfigStateChecks: gcpStateChecks(gcpOnboarding, map[string]knownvalue.Check{
				"module_source":  knownvalue.Null(),
				"module_version": knownvalue.Null(),
			}),
		}},
	})
}

func TestGcpOnboardingParametersNeedTheRightTargetArguments(t *testing.T) {
	startGcpFake(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: gcpOnboardingConfig(gcpProjectTarget + "\n  " + `organization_id = "` + gcpOrganization + `"`), ExpectError: regexp.MustCompile(`Invalid Attribute Combination`)},
			{Config: gcpOnboardingConfig(""), ExpectError: regexp.MustCompile(`Missing Attribute Configuration`)},
			{Config: gcpOnboardingConfig(`organization_id = "` + gcpOrganization + `"`), ExpectError: regexp.MustCompile(`Missing service_account_project_id`)},
			{Config: gcpOnboardingConfig(gcpProjectTarget + "\n  " + `service_account_project_id = "` + gcpHostProject + `"`), ExpectError: regexp.MustCompile(`must be the project`)},
			{Config: gcpOnboardingConfig(`project_id = "BAD"`), ExpectError: regexp.MustCompile(`GCP project ID`)},
		},
	})
}

func TestGcpOnboardingParametersExplainAMissingPreview(t *testing.T) {
	startGcpFake(t, fakeapi.WithGcpPreviewDisabled())

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config:      gcpOnboardingConfig(gcpProjectTarget),
			ExpectError: regexp.MustCompile(`(?s)preview that Act enables per tenant.*public-api-preview-operations--enabled`),
		}},
	})
}
