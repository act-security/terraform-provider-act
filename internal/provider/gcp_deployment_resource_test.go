//go:build actinternal

package provider_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/act-security/terraform-provider-act/internal/fakeapi"
	"github.com/act-security/terraform-provider-act/internal/fakeapi/gen"
)

type gcpCase struct {
	target string
	email  string
	body   string
	extra  string
}

func (c gcpCase) config() string {
	email := c.email
	if email == "" {
		email = "data.act_gcp_onboarding_parameters.this.service_account_email"
	}
	return requiredProviders + fmt.Sprintf(`
provider "act" {}

data "act_gcp_onboarding_parameters" "this" {
  %s
}

resource "act_gcp_deployment" "this" {
  deployment_id         = data.act_gcp_onboarding_parameters.this.deployment_id
  service_account_email = %s
  %s
%s
}
%s
`, c.target, email, c.target, c.body, c.extra)
}

func TestGcpProjectDeploymentLifecycle(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	renamed := gcpCase{target: gcpProjectTarget, body: `
  name                = "production"
  tags                = { team = "platform" }
  deployment_method   = "cli"
  deletion_protection = true
`}
	unprotected := gcpCase{target: gcpProjectTarget, body: `
  name                = "production"
  tags                = { team = "platform" }
  deployment_method   = "cli"
  deletion_protection = false
`}
	lookup := unprotected
	lookup.extra = `
data "act_deployment" "by_target" {
  target = act_gcp_deployment.this.project_id
  cloud  = "gcp"
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: gcpCase{target: gcpProjectTarget}.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id":                         knownvalue.StringExact(id),
					"status":                     knownvalue.StringExact("active"),
					"name":                       knownvalue.StringExact(gcpProject),
					"project_id":                 knownvalue.StringExact(gcpProject),
					"organization_id":            knownvalue.Null(),
					"service_account_project_id": knownvalue.StringExact(gcpProject),
					"service_account_email":      knownvalue.StringExact(s.GcpServiceAccountEmail(id, gcpProject)),
					"deletion_protection":        knownvalue.Bool(false),
					"deployment_method":          knownvalue.StringExact("terraform"),
					"reverify_on_failure":        knownvalue.Bool(true),
					"permission_groups":          knownvalue.Null(),
					"tags":                       knownvalue.Null(),
					"created_via":                knownvalue.StringExact("api"),
					"session_binding":            knownvalue.StringExact(s.GcpSessionBinding(id)),
					"console_url":                knownvalue.StringExact(fakeapi.ConsoleOrigin + "/settings/deployments/" + id),
					"permission_group_statuses":  knownvalue.ListSizeExact(1),
				}),
				Check: gcpBodiesNeverCarry(s, "serviceAccountEmail"),
			},
			{
				Config:   gcpCase{target: gcpProjectTarget}.config(),
				PlanOnly: true,
			},
			{
				Config: renamed.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id":                  knownvalue.StringExact(id),
					"name":                knownvalue.StringExact("production"),
					"deployment_method":   knownvalue.StringExact("cli"),
					"deletion_protection": knownvalue.Bool(true),
				}),
			},
			{
				PreConfig: func() {
					if !s.FailDeploymentOutOfBand(fakeapi.DeploymentFailure{DeploymentID: id, Code: "SERVICE_ACCOUNT_BINDING_MISSING", Message: "The workload identity binding is missing"}) {
						t.Fatal("the deployment is missing from the fake")
					}
				},
				Config: renamed.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
					plancheck.ExpectUnknownValue(gcpAddress, tfjsonpath.New("status")),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"status":     knownvalue.StringExact("active"),
					"error_code": knownvalue.Null(),
				}),
				Check: requestCount(s, "POST", id+"/verify", 1),
			},
			{
				Config: unprotected.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"deletion_protection": knownvalue.Bool(false),
				}),
			},
			{
				Config: lookup.config(),
				ConfigStateChecks: gcpStateChecks("data.act_deployment.by_target", map[string]knownvalue.Check{
					"id":    knownvalue.StringExact(id),
					"scope": knownvalue.StringExact("project"),
				}),
			},
			{
				ResourceName:            gcpAddress,
				ImportState:             true,
				ImportStateId:           "project/" + gcpProject,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
			{
				ResourceName:            gcpAddress,
				ImportState:             true,
				ImportStateId:           id,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
			{
				PreConfig: func() { s.DeleteDeploymentOutOfBand(id) },
				Config:    unprotected.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionCreate),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"id": knownvalue.StringExact(id)}),
			},
		},
	})
}

func gcpBodiesNeverCarry(s *fakeapi.Servers, forbidden string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		for _, body := range s.GcpRequestBodies() {
			if strings.Contains(body, forbidden) {
				return fmt.Errorf("a request body carries %s: %s", forbidden, body)
			}
		}
		return nil
	}
}

func gcpGroupsOn(s *fakeapi.Servers, id string) (map[gen.GcpPermissionGroupStatusKey]bool, error) {
	item, ok := s.GcpDeployment(id)
	if !ok || item.PermissionGroups == nil {
		return nil, fmt.Errorf("deployment %s has no permission groups in the fake", id)
	}
	on := map[gen.GcpPermissionGroupStatusKey]bool{}
	for _, group := range *item.PermissionGroups {
		on[group.Key] = group.On
	}
	return on, nil
}

func actHasGroups(s *fakeapi.Servers, id string, want map[gen.GcpPermissionGroupStatusKey]bool) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := gcpGroupsOn(s, id)
		if err != nil {
			return err
		}
		for key, on := range want {
			if got[key] != on {
				return fmt.Errorf("Act has %s on = %t, want %t", key, got[key], on)
			}
		}
		return nil
	}
}

func lastGcpBodyHas(s *fakeapi.Servers, wanted ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		bodies := s.GcpRequestBodies()
		if len(bodies) == 0 {
			return fmt.Errorf("the fake saw no GCP write")
		}
		last := bodies[len(bodies)-1]
		for _, want := range wanted {
			if !strings.Contains(last, want) {
				return fmt.Errorf("the last write %s does not contain %s", last, want)
			}
		}
		return nil
	}
}

const (
	adminLogsGroups = `
  permission_groups = {
    access_map          = {}
    admin_activity_logs = { logs_project = "act-logs-project", logs_region = "us-central1" }
  }
`
	allGroups = `
  permission_groups = {
    access_map          = {}
    admin_activity_logs = { logs_project = "act-logs-project", logs_region = "us-central1" }
    data_access_logs    = {}
  }
`
)

func TestGcpOrganizationDeploymentSendsEveryGroupAndChangesThemInPlace(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpOrganizationDeploymentID(gcpOrganization)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: gcpCase{target: gcpOrgTarget}.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id":                         knownvalue.StringExact(id),
					"organization_id":            knownvalue.StringExact(gcpOrganization),
					"project_id":                 knownvalue.Null(),
					"service_account_project_id": knownvalue.StringExact(gcpHostProject),
					"deletion_protection":        knownvalue.Bool(false),
					"permission_groups":          knownvalue.Null(),
					"permission_group_statuses":  knownvalue.ListSizeExact(4),
				}),
				Check: resource.ComposeTestCheckFunc(
					lastGcpBodyHas(s, `"admin_activity_logs":{"on":false}`, `"data_access_logs":{"on":false}`, `"workspace_directory":{"on":false}`),
					actHasGroups(s, id, map[gen.GcpPermissionGroupStatusKey]bool{"access_map": true, "admin_activity_logs": false, "data_access_logs": false, "workspace_directory": false}),
					gcpBodiesNeverCarry(s, "serviceAccountEmail"),
				),
			},
			{
				Config: gcpCase{target: gcpOrgTarget, body: adminLogsGroups}.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id": knownvalue.StringExact(id),
					"permission_groups": knownvalue.ObjectPartial(map[string]knownvalue.Check{
						"admin_activity_logs": knownvalue.ObjectExact(map[string]knownvalue.Check{
							"logs_project": knownvalue.StringExact("act-logs-project"),
							"logs_region":  knownvalue.StringExact("us-central1"),
						}),
						"data_access_logs": knownvalue.Null(),
					}),
				}),
				Check: resource.ComposeTestCheckFunc(
					lastGcpBodyHas(s, `"logProjectId":"act-logs-project"`, `"region":"us-central1"`, `"admin_activity_logs":{"details"`),
					actHasGroups(s, id, map[gen.GcpPermissionGroupStatusKey]bool{"admin_activity_logs": true, "data_access_logs": false}),
				),
			},
			{
				Config:   gcpCase{target: gcpOrgTarget, body: adminLogsGroups}.config(),
				PlanOnly: true,
			},
			{
				Config: gcpCase{target: gcpOrgTarget, body: allGroups}.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				Check: actHasGroups(s, id, map[gen.GcpPermissionGroupStatusKey]bool{"admin_activity_logs": true, "data_access_logs": true}),
			},
			{
				PreConfig: func() { s.SetGcpGroupOn(id, gen.GcpPermissionGroupStatusKeyDataAccessLogs, false) },
				Config:    gcpCase{target: gcpOrgTarget, body: allGroups}.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				Check: actHasGroups(s, id, map[gen.GcpPermissionGroupStatusKey]bool{"data_access_logs": true}),
			},
			{
				PreConfig: func() {
					s.SetGcpGroupStatus(id, gen.GcpPermissionGroupStatusKeyAdminActivityLogs, gen.PermissionGroupStatusNotDeployed)
				},
				Config:   gcpCase{target: gcpOrgTarget, body: allGroups}.config(),
				PlanOnly: true,
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"permission_group_statuses": knownvalue.ListPartial(map[int]knownvalue.Check{
						1: knownvalue.ObjectExact(map[string]knownvalue.Check{
							"key":    knownvalue.StringExact("admin_activity_logs"),
							"on":     knownvalue.Bool(true),
							"status": knownvalue.StringExact("not_deployed"),
						}),
					}),
				}),
			},
			{
				ResourceName:            gcpAddress,
				ImportState:             true,
				ImportStateId:           "organization/" + gcpOrganization,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts", "permission_group_statuses.1.status", "permission_groups.access_map", "permission_groups.admin_activity_logs.logs_project", "permission_groups.admin_activity_logs.logs_region"},
			},
			{
				Config: gcpCase{target: gcpOrgTarget}.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				Check: actHasGroups(s, id, map[gen.GcpPermissionGroupStatusKey]bool{"admin_activity_logs": false, "data_access_logs": false}),
			},
		},
	})
}

func TestGcpGroupsAreCheckedAtPlan(t *testing.T) {
	startGcpFake(t)
	cases := map[string]gcpCase{
		`only\s+access_map`: {target: gcpProjectTarget, body: adminLogsGroups},
		`data_access_logs\s+needs\s+admin_activity_logs`: {target: gcpOrgTarget, body: "  permission_groups = { data_access_logs = {} }"},
		`must\s+be\s+the\s+project`:                      {target: gcpProjectTarget + "\n  service_account_project_id = \"" + gcpHostProject + "\""},
		`needs\s+the\s+project\s+that\s+hosts`:           {target: `organization_id = "` + gcpOrganization + `"`},
		`GCP\s+region`:                                   {target: gcpOrgTarget, body: `  permission_groups = { admin_activity_logs = { logs_region = "mars" } }`},
	}
	steps := []resource.TestStep{}
	for pattern, c := range cases {
		steps = append(steps, resource.TestStep{Config: c.config(), PlanOnly: true, ExpectError: regexp.MustCompile(pattern)})
	}
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: factories(), Steps: steps})
}

func TestGcpOrganizationDeletionProtectionBlocksDestroyAtPlan(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpOrganizationDeploymentID(gcpOrganization)
	protected := gcpCase{target: gcpOrgTarget, body: "  deletion_protection = true"}
	otherHost := gcpCase{target: `organization_id = "` + gcpOrganization + `"` + "\n  " + `service_account_project_id = "` + gcpOtherProject + `"`, body: "  deletion_protection = true"}
	unprotected := gcpCase{target: gcpOrgTarget, body: "  deletion_protection = false"}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config:            protected.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"deletion_protection": knownvalue.Bool(true)}),
			},
			{
				Config:            gcpCase{target: gcpOrgTarget}.config(),
				PlanOnly:          true,
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"deletion_protection": knownvalue.Bool(true)}),
			},
			{
				Config:      protected.config(),
				Destroy:     true,
				ExpectError: regexp.MustCompile(`(?s)Act refuses to delete ` + id + ` while\s+deletion_protection is true`),
			},
			{
				Config:      otherHost.config(),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`This change replaces`),
			},
			{
				Config: unprotected.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"deletion_protection": knownvalue.Bool(false)}),
			},
		},
	})
	for _, req := range s.Recorder().Requests() {
		if req.Method == "DELETE" && req.Status == 409 {
			t.Fatal("the provider sent a delete for a protected deployment instead of stopping at the plan")
		}
	}
}

func TestGcpDeploymentReplacesItWhenTheTargetChanges(t *testing.T) {
	s := startGcpFake(t)
	other := `project_id = "` + gcpOtherProject + `"`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: gcpCase{target: gcpProjectTarget}.config()},
			{
				Config: gcpCase{target: other}.config(),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(gcpAddress, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id": knownvalue.StringExact(s.GcpProjectDeploymentID(gcpOtherProject)),
				}),
				Check: func(*terraform.State) error {
					if _, ok := s.GcpDeployment(s.GcpProjectDeploymentID(gcpProject)); ok {
						return fmt.Errorf("the replaced deployment is still in the fake")
					}
					return nil
				},
			},
		},
	})
}

func TestGcpDeploymentWaitsForTheIAMBindingsToPropagate(t *testing.T) {
	s := startGcpFake(t)
	email := s.GcpServiceAccountEmail(s.GcpProjectDeploymentID(gcpProject), gcpProject)
	propagating := fakeapi.VerificationFailure{RetryClass: fakeapi.RetryClassPropagate, CloudErrorCode: gcpDeniedByPolicy}
	s.QueueVerificationFailures(email, propagating, propagating)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config:            gcpCase{target: gcpProjectTarget}.config(),
			ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"status": knownvalue.StringExact("active")}),
			Check:             requestCount(s, "POST", "/v1/deployments/gcp", 3),
		}},
	})
}

func TestGcpDeploymentStopsOnARepeatedDeterministicFailure(t *testing.T) {
	s := startGcpFake(t)
	email := s.GcpServiceAccountEmail(s.GcpProjectDeploymentID(gcpProject), gcpProject)
	missing := fakeapi.VerificationFailure{RetryClass: fakeapi.RetryClassDetermined, CloudErrorCode: "WORKLOAD_IDENTITY_USER_MISSING", Hint: "Grant roles/iam.workloadIdentityUser on the service account."}
	s.QueueVerificationFailures(email, missing, missing, missing)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config:      gcpCase{target: gcpProjectTarget}.config(),
				ExpectError: regexp.MustCompile(`(?s)service_account_email.*Act could not use the service account:\s+WORKLOAD_IDENTITY_USER_MISSING.*same\s+answer 2 times.*GCP\s+side.*Nothing\s+was\s+stored`),
			},
			{
				PreConfig: func() {
					if n := s.GcpDeploymentCount(); n != 0 {
						t.Fatalf("a failed create stored %d deployments", n)
					}
				},
				Config:             gcpCase{target: gcpProjectTarget}.config(),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func TestGcpDeploymentLeavesAFailureAloneWhenReverifyIsOff(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	config := gcpCase{target: gcpProjectTarget, body: "  reverify_on_failure = false"}.config()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					s.FailDeploymentOutOfBand(fakeapi.DeploymentFailure{DeploymentID: id, Code: "SERVICE_ACCOUNT_BINDING_MISSING", Message: "The binding is missing"})
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"status":     knownvalue.StringExact("failed"),
					"error_code": knownvalue.StringExact("SERVICE_ACCOUNT_BINDING_MISSING"),
				}),
				Check: requestCount(s, "POST", id+"/verify", 0),
			},
		},
	})
}

func TestGcpDeploymentRetriesOnceWhenOnlyTheETagMoved(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: gcpCase{target: gcpProjectTarget}.config()},
			{
				PreConfig:         func() { s.ChangeGcpDeploymentBeforeNextPatch(id, func(*gen.GcpDeployment) {}) },
				Config:            gcpCase{target: gcpProjectTarget, body: `  name = "renamed"`}.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{"name": knownvalue.StringExact("renamed")}),
				Check:             requestCount(s, "PATCH", id, 2),
			},
		},
	})
}

func TestGcpDeploymentStopsWhenSomeoneChangedItDuringTheApply(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: gcpCase{target: gcpProjectTarget}.config()},
			{
				PreConfig: func() {
					s.ChangeGcpDeploymentBeforeNextPatch(id, func(item *gen.GcpDeployment) { item.Name = "set-in-the-console" })
				},
				Config:      gcpCase{target: gcpProjectTarget, body: `  name = "renamed"`}.config(),
				ExpectError: regexp.MustCompile(`Someone changed deployment ` + id),
			},
		},
	})
}

func TestGcpDeploymentPrintsAnImportBlockWhenOneExists(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	second := gcpCase{target: gcpProjectTarget, extra: fmt.Sprintf(`
resource "act_gcp_deployment" "again" {
  deployment_id         = %q
  project_id            = %q
  service_account_email = act_gcp_deployment.this.service_account_email
  depends_on            = [act_gcp_deployment.this]
}
`, id, gcpProject)}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config:      second.config(),
			ExpectError: regexp.MustCompile(`(?s)import \{\s+to = act_gcp_deployment.<name>\s+id = "` + id + `"`),
		}},
	})
}

func TestGcpDeploymentImportIDs(t *testing.T) {
	s := startGcpFake(t)
	s.SeedGcpDeployment(fakeapi.SeededGcpDeployment{ProjectID: gcpProject})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config:        gcpCase{target: gcpProjectTarget}.config(),
				ResourceName:  gcpAddress,
				ImportState:   true,
				ImportStateId: "folder/123",
				ExpectError:   regexp.MustCompile(`Invalid import ID`),
			},
			{
				Config:        gcpCase{target: gcpProjectTarget}.config(),
				ResourceName:  gcpAddress,
				ImportState:   true,
				ImportStateId: "project/" + gcpOtherProject,
				ExpectError:   regexp.MustCompile(`This tenant has no GCP project deployment for\s+` + gcpOtherProject),
			},
			{
				Config:        gcpCase{target: gcpProjectTarget}.config(),
				ResourceName:  gcpAddress,
				ImportState:   true,
				ImportStateId: "organization/" + gcpOrganization,
				ExpectError:   regexp.MustCompile(`This tenant has no GCP organization deployment for\s+` + gcpOrganization),
			},
		},
	})
}

func TestGcpDeploymentRefusesAMismatchedServiceAccountBeforeCallingAct(t *testing.T) {
	s := startGcpFake(t)
	wrong := `"act-00000000@` + gcpProject + `.iam.gserviceaccount.com"`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config:      gcpCase{target: gcpProjectTarget, email: wrong}.config(),
				ExpectError: regexp.MustCompile(`(?s)does not match Act's.*Nothing\s+was\s+sent`),
			},
			{
				Config:      gcpCase{target: gcpProjectTarget}.config(),
				Check:       resource.TestCheckResourceAttrSet(gcpAddress, "id"),
				ExpectError: nil,
			},
			{
				Config:      gcpCase{target: gcpProjectTarget, email: wrong}.config(),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)does not match Act's.*service_account_email`),
			},
		},
	})
	for _, req := range s.Recorder().Requests() {
		if req.Method == "POST" && strings.HasSuffix(req.Path, "/v1/deployments/gcp") && req.Status != 201 {
			t.Fatalf("a create went to Act with a service account Act did not derive: status %d", req.Status)
		}
	}
}

func TestAReadOnlyKeyCannotApplyAGcpDeployment(t *testing.T) {
	s := startGcpFake(t, fakeapi.WithKey(fakeapi.TerraformDeploymentsPlanKey))

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config:             gcpCase{target: gcpProjectTarget}.config(),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config:      gcpCase{target: gcpProjectTarget}.config(),
				ExpectError: regexp.MustCompile(`(?s)This apply creates act_gcp_deployment, which needs the\s+deployments:write\s+scope.*Nothing\s+was\s+sent\s+to\s+Act`),
			},
		},
	})

	if n := publicAPIWrites(s); n != 0 {
		t.Fatalf("the provider sent %d write requests with a read-only key, want none", n)
	}
}

func TestGcpDeploymentExplainsAMissingPreview(t *testing.T) {
	startGcpFake(t, fakeapi.WithGcpPreviewDisabled())

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config:      gcpCase{target: gcpProjectTarget}.config(),
			ExpectError: regexp.MustCompile(`(?s)preview that Act enables per tenant.*public-api-preview-operations--enabled`),
		}},
	})
}

func TestGcpActPrincipalIsSetOnCreateAndImportAndMatchesTheOnboardingValue(t *testing.T) {
	s := startGcpFake(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	principal := s.GcpActPrincipal(id)
	config := gcpCase{target: gcpProjectTarget}.config()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: config,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(gcpAddress, tfjsonpath.New("act_principal"), knownvalue.StringExact(principal)),
					statecheck.ExpectKnownValue(gcpOnboarding, tfjsonpath.New("act_principal"), knownvalue.StringExact(principal)),
					statecheck.CompareValuePairs(gcpAddress, tfjsonpath.New("act_principal"), gcpOnboarding, tfjsonpath.New("act_principal"), compare.ValuesSame()),
				},
			},
			{
				ResourceName:  gcpAddress,
				ImportState:   true,
				ImportStateId: "project/" + gcpProject,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 || states[0].Attributes["act_principal"] != principal {
						return fmt.Errorf("the imported act_principal is not %s: %v", principal, states)
					}
					return nil
				},
			},
			{
				Config:   config,
				PlanOnly: true,
			},
		},
	})
}

func TestGcpActPrincipalIsNullForADeploymentCreatedBeforeItWasRecorded(t *testing.T) {
	s := startGcpFake(t)
	id := s.SeedGcpDeployment(fakeapi.SeededGcpDeployment{ProjectID: gcpProject, Legacy: true})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: gcpCase{target: gcpProjectTarget, extra: `
import {
  to = act_gcp_deployment.this
  id = "project/` + gcpProject + `"
}
`}.config(),
				ConfigStateChecks: gcpStateChecks(gcpAddress, map[string]knownvalue.Check{
					"id":                         knownvalue.StringExact(id),
					"act_principal":              knownvalue.Null(),
					"session_binding":            knownvalue.Null(),
					"workload_identity_provider": knownvalue.Null(),
				}),
			},
		},
	})
}
