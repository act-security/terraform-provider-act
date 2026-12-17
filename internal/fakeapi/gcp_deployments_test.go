package fakeapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/act-security/terraform-provider-act/internal/fakeapi"
)

const (
	gcpProject      = "act-test-project"
	gcpOrganization = "123456789012"
	gcpHost         = "act-host-project"
)

type gcpAnswer struct {
	status int
	etag   string
	body   map[string]any
}

func objectAt(parent map[string]any, key string) map[string]any {
	if object, ok := parent[key].(map[string]any); ok {
		return object
	}
	return nil
}

func (a gcpAnswer) errorDetail(key string) any {
	return objectAt(objectAt(a.body, "error"), "details")[key]
}

func callGCP(t *testing.T, s *fakeapi.Servers, method, path, body string, headers map[string]string) gcpAnswer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.APIOrigin()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token(t, s, s.APIOrigin()))
	req.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	answer := gcpAnswer{status: resp.StatusCode, etag: resp.Header.Get("ETag"), body: map[string]any{}}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &answer.body); err != nil {
			t.Fatalf("%s %s: body %q is not JSON", method, path, raw)
		}
	}
	return answer
}

func TestGcpPreviewDisabledAnswers403ForEveryOperation(t *testing.T) {
	s := fakeapi.Start(t, fakeapi.WithGcpPreviewDisabled())
	id := "00000000-0000-4000-8000-000000000002"
	for method, path := range map[string]string{
		http.MethodGet:    "/v1/deployments/gcp/" + id,
		http.MethodDelete: "/v1/deployments/gcp/" + id,
	} {
		answer := callGCP(t, s, method, path, "", nil)
		errBody := objectAt(answer.body, "error")
		if answer.status != http.StatusForbidden || errBody["code"] != "feature_disabled" {
			t.Errorf("%s %s = %d %v, want 403 feature_disabled", method, path, answer.status, answer.body)
		}
	}
	if answer := callGCP(t, s, http.MethodGet, "/v1/onboarding/gcp?projectId="+gcpProject, "", nil); answer.status != http.StatusForbidden {
		t.Errorf("onboarding = %d, want 403", answer.status)
	}
}

func TestGcpOnboardingDerivesTheTargetValues(t *testing.T) {
	s := fakeapi.Start(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	answer := callGCP(t, s, http.MethodGet, "/v1/onboarding/gcp?projectId="+gcpProject, "", nil)
	if answer.status != http.StatusOK || answer.body["deploymentId"] != id || answer.body["serviceAccountEmail"] != s.GcpServiceAccountEmail(id, gcpProject) || answer.body["actPrincipal"] != s.GcpActPrincipal(id) {
		t.Fatalf("project onboarding = %d %v", answer.status, answer.body)
	}
	for path, reason := range map[string]string{
		"/v1/onboarding/gcp?organizationId=" + gcpOrganization:                               "required_with_organization_id",
		"/v1/onboarding/gcp?projectId=" + gcpProject + "&serviceAccountProjectId=" + gcpHost: "must_equal_project_id",
		"/v1/onboarding/gcp?projectId=" + gcpProject + "&organizationId=" + gcpOrganization:  "exactly_one_target",
	} {
		answer := callGCP(t, s, http.MethodGet, path, "", nil)
		if answer.status != http.StatusBadRequest || answer.errorDetail("reason") != reason {
			t.Errorf("GET %s = %d %v, want 400 %s", path, answer.status, answer.body, reason)
		}
	}
}

func TestGcpDeploymentLifecycleOverHTTP(t *testing.T) {
	s := fakeapi.Start(t)
	id := s.GcpOrganizationDeploymentID(gcpOrganization)
	create := `{"deploymentId":"` + id + `","organizationId":"` + gcpOrganization + `","serviceAccountProjectId":"` + gcpHost + `","groups":{"data_access_logs":{"on":true}}}`
	created := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", create, map[string]string{"Idempotency-Key": "k1"})
	if created.status != http.StatusCreated || created.body["deletionProtection"] != false || created.body["serviceAccountEmail"] != s.GcpServiceAccountEmail(id, gcpHost) {
		t.Fatalf("create = %d %v", created.status, created.body)
	}
	if replay := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", create, map[string]string{"Idempotency-Key": "k1"}); replay.status != http.StatusCreated || replay.etag != created.etag {
		t.Fatalf("replay = %d etag %q, want 201 with %q", replay.status, replay.etag, created.etag)
	}
	if reused := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", `{"deploymentId":"`+id+`"}`, map[string]string{"Idempotency-Key": "k1"}); reused.status != http.StatusUnprocessableEntity {
		t.Fatalf("a reused key with another body = %d, want 422", reused.status)
	}
	again := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", create, map[string]string{"Idempotency-Key": "k2"})
	if again.status != http.StatusConflict || again.errorDetail("deploymentId") != id {
		t.Fatalf("a second deployment of the target = %d %v, want 409 naming %s", again.status, again.body, id)
	}

	path := "/v1/deployments/gcp/" + id
	stale := callGCP(t, s, http.MethodPatch, path, `{"name":"renamed"}`, map[string]string{"If-Match": `"stale"`})
	if stale.status != http.StatusPreconditionFailed {
		t.Fatalf("a stale If-Match = %d, want 412", stale.status)
	}
	patched := callGCP(t, s, http.MethodPatch, path, `{"name":"renamed","groups":{"admin_activity_logs":{"on":false}}}`, map[string]string{"If-Match": created.etag})
	if patched.status != http.StatusBadRequest || patched.errorDetail("reason") != "needs_admin_activity_logs" {
		t.Fatalf("turning admin_activity_logs off under data_access_logs = %d %v, want 400 needs_admin_activity_logs", patched.status, patched.body)
	}
	patched = callGCP(t, s, http.MethodPatch, path, `{"name":"renamed","deletionProtection":true}`, map[string]string{"If-Match": created.etag})
	if patched.status != http.StatusOK || patched.body["name"] != "renamed" || patched.etag == created.etag {
		t.Fatalf("patch = %d %v", patched.status, patched.body)
	}
	if blocked := callGCP(t, s, http.MethodDelete, path, "", nil); blocked.status != http.StatusConflict {
		t.Fatalf("delete of a protected deployment = %d, want 409", blocked.status)
	}
	callGCP(t, s, http.MethodPatch, path, `{"deletionProtection":false}`, map[string]string{"If-Match": patched.etag})
	deleted := callGCP(t, s, http.MethodDelete, path, "", nil)
	if deleted.status != http.StatusOK || deleted.body["cleanupRequired"] == nil {
		t.Fatalf("delete = %d %v", deleted.status, deleted.body)
	}
	if gone := callGCP(t, s, http.MethodGet, path, "", nil); gone.status != http.StatusNotFound {
		t.Fatalf("get after delete = %d, want 404", gone.status)
	}
}

func TestGcpProjectScopeOffersOnlyTheAccessMap(t *testing.T) {
	s := fakeapi.Start(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	body := `{"deploymentId":"` + id + `","projectId":"` + gcpProject + `","groups":{"admin_activity_logs":{"on":true}}}`
	answer := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", body, map[string]string{"Idempotency-Key": "k"})
	if answer.status != http.StatusBadRequest || answer.errorDetail("attribute") != "groups.admin_activity_logs" || answer.errorDetail("reason") != "not_available_for_scope" {
		t.Fatalf("create = %d %v, want 400 groups.admin_activity_logs not_available_for_scope", answer.status, answer.body)
	}
	if s.GcpDeploymentCount() != 0 {
		t.Fatal("a rejected create stored a deployment")
	}
}

func TestGcpCreateRejectsAnIDActDidNotDerive(t *testing.T) {
	s := fakeapi.Start(t)
	body := `{"deploymentId":"00000000-0000-4000-8000-0000000000aa","projectId":"` + gcpProject + `"}`
	answer := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", body, map[string]string{"Idempotency-Key": "k"})
	if answer.status != http.StatusBadRequest || answer.errorDetail("reason") != "not_derived_for_target" {
		t.Fatalf("create = %d %v, want 400 not_derived_for_target", answer.status, answer.body)
	}
}

func TestGcpQueuedVerificationFailureStoresNothing(t *testing.T) {
	s := fakeapi.Start(t)
	id := s.GcpProjectDeploymentID(gcpProject)
	s.QueueVerificationFailures(s.GcpServiceAccountEmail(id, gcpProject), fakeapi.VerificationFailure{RetryClass: fakeapi.RetryClassDetermined, CloudErrorCode: "PERMISSION_DENIED"})
	answer := callGCP(t, s, http.MethodPost, "/v1/deployments/gcp", `{"deploymentId":"`+id+`","projectId":"`+gcpProject+`"}`, map[string]string{"Idempotency-Key": "k"})
	if answer.status != http.StatusUnprocessableEntity || answer.errorDetail("attribute") != "serviceAccountEmail" || s.GcpDeploymentCount() != 0 {
		t.Fatalf("create = %d %v with %d stored, want 422 on serviceAccountEmail and nothing stored", answer.status, answer.body, s.GcpDeploymentCount())
	}
}
