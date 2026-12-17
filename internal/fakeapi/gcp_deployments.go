package fakeapi

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/act-security/terraform-provider-act/internal/fakeapi/gen"
)

const (
	GcpModuleSource         = "act-security/act/gcp"
	GcpWorkloadIdentityPool = "projects/123456789012/locations/global/workloadIdentityPools/act-fake-pool"
	gcpWorkloadProvider     = "act-fake-provider"
	gcpServiceAccountDomain = ".iam.gserviceaccount.com"
	gcpSessionBindingLength = 20
	gcpServiceAccountPrefix = "act-"
	gcpServiceAccountSuffix = 8
)

var (
	gcpGroupKeys      = []gen.GcpPermissionGroupStatusKey{gen.GcpPermissionGroupStatusKeyAccessMap, gen.GcpPermissionGroupStatusKeyAdminActivityLogs, gen.GcpPermissionGroupStatusKeyDataAccessLogs, gen.GcpPermissionGroupStatusKeyWorkspaceDirectory}
	gcpServiceAccount = credentialCheck{attribute: "serviceAccountEmail", message: "Act could not impersonate the service account"}
)

type gcpGroup struct {
	on     bool
	status gen.PermissionGroupStatus
}

type storedGcpDeployment struct {
	item    gen.GcpDeployment
	groups  map[gen.GcpPermissionGroupStatusKey]*gcpGroup
	version int
}

type idempotentGcpDeployment struct {
	body     string
	response gen.GcpDeployment
	etag     string
}

type gcpDeployments struct {
	byID        map[string]*storedGcpDeployment
	idempotency map[string]idempotentGcpDeployment
	pending     map[string]func(*gen.GcpDeployment)
	bodies      []string
}

func newGcpDeployments() gcpDeployments {
	return gcpDeployments{
		byID:        map[string]*storedGcpDeployment{},
		idempotency: map[string]idempotentGcpDeployment{},
		pending:     map[string]func(*gen.GcpDeployment){},
	}
}

type gcpTarget struct {
	scope       gen.DeploymentScope
	targetID    string
	hostProject string
}

func (t gcpTarget) deploymentTarget() deploymentTarget {
	return deploymentTarget{naturalKey: "gcp:" + string(t.scope) + ":" + t.targetID}
}

func gcpTargetOf(projectID, organizationID, serviceAccountProjectID *string) (gcpTarget, *gen.ErrorEnvelope) {
	switch {
	case projectID != nil && organizationID == nil:
		if serviceAccountProjectID != nil && *serviceAccountProjectID != *projectID {
			e := invalid("serviceAccountProjectId", "must_equal_project_id")
			return gcpTarget{}, &e
		}
		return gcpTarget{scope: gen.DeploymentScopeProject, targetID: *projectID, hostProject: *projectID}, nil
	case organizationID != nil && projectID == nil && serviceAccountProjectID != nil:
		return gcpTarget{scope: gen.DeploymentScopeOrganization, targetID: *organizationID, hostProject: *serviceAccountProjectID}, nil
	case organizationID != nil && projectID == nil:
		e := invalid("serviceAccountProjectId", "required_with_organization_id")
		return gcpTarget{}, &e
	default:
		e := invalid("projectId", "exactly_one_target")
		return gcpTarget{}, &e
	}
}

func (f *Fake) GcpProjectDeploymentID(projectID string) string {
	return f.deploymentID(gcpTarget{scope: gen.DeploymentScopeProject, targetID: projectID}.deploymentTarget())
}

func (f *Fake) GcpOrganizationDeploymentID(organizationID string) string {
	return f.deploymentID(gcpTarget{scope: gen.DeploymentScopeOrganization, targetID: organizationID}.deploymentTarget())
}

func (f *Fake) GcpServiceAccountEmail(deploymentID, hostProject string) string {
	return gcpServiceAccountID(deploymentID) + "@" + hostProject + gcpServiceAccountDomain
}

func (f *Fake) GcpSessionBinding(deploymentID string) string {
	return derivedExternalID(deploymentID)[:gcpSessionBindingLength]
}

func (f *Fake) GcpActPrincipal(deploymentID string) string {
	return "principal://iam.googleapis.com/" + GcpWorkloadIdentityPool + "/subject/" + f.GcpSessionBinding(deploymentID)
}

func gcpServiceAccountID(deploymentID string) string {
	return gcpServiceAccountPrefix + deploymentID[:gcpServiceAccountSuffix]
}

type SeededGcpDeployment struct {
	ProjectID      string
	OrganizationID string
	HostProject    string
	Method         gen.GcpDeploymentMethod
	Legacy         bool
}

func (f *Fake) SeedGcpDeployment(seed SeededGcpDeployment) string {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	target := gcpTarget{scope: gen.DeploymentScopeProject, targetID: seed.ProjectID, hostProject: seed.ProjectID}
	if seed.OrganizationID != "" {
		target = gcpTarget{scope: gen.DeploymentScopeOrganization, targetID: seed.OrganizationID, hostProject: seed.HostProject}
	}
	body := gen.GcpDeploymentCreate{DeploymentID: f.deploymentID(target.deploymentTarget())}
	if seed.Method != "" {
		body.DeploymentMethod = &seed.Method
	}
	stored := f.newGcpDeployment(body, target)
	stored.item.CreatedVia = deploymentSource(gen.DeploymentChangeSourceUI)
	if seed.Legacy {
		stored.item.SessionBinding, stored.item.WorkloadIdentityProvider, stored.item.ActPrincipal = nil, nil, nil
	}
	f.deployments.gcp.byID[stored.item.ID] = stored
	return stored.item.ID
}

func (f *Fake) ChangeGcpDeploymentBeforeNextPatch(id string, change func(*gen.GcpDeployment)) {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	f.deployments.gcp.pending[id] = change
}

func (f *Fake) SetGcpGroupStatus(id string, key gen.GcpPermissionGroupStatusKey, status gen.PermissionGroupStatus) bool {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	stored, ok := f.deployments.gcp.byID[id]
	if !ok {
		return false
	}
	stored.groups[key].status = status
	return true
}

func (f *Fake) SetGcpGroupOn(id string, key gen.GcpPermissionGroupStatusKey, on bool) bool {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	stored, ok := f.deployments.gcp.byID[id]
	if !ok {
		return false
	}
	stored.groups[key].on = on
	stored.version++
	return true
}

func (f *Fake) GcpDeployment(id string) (gen.GcpDeployment, bool) {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	stored, ok := f.deployments.gcp.byID[id]
	if !ok {
		return gen.GcpDeployment{}, false
	}
	return stored.render(), true
}

func (f *Fake) GcpDeploymentCount() int {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	return len(f.deployments.gcp.byID)
}

func (s *apiServer) gcpPreviewDisabled() bool {
	return s.fake.cfg.GcpPreviewDisabled
}

func (s *apiServer) GetGcpOnboarding(_ context.Context, req gen.GetGcpOnboardingRequestObject) (gen.GetGcpOnboardingResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.GetGcpOnboarding403JSONResponse{Body: featureDisabled()}, nil
	}
	params := req.Params
	target, failure := gcpTargetOf(params.ProjectID, params.OrganizationID, params.ServiceAccountProjectID)
	if failure != nil {
		return gen.GetGcpOnboarding400JSONResponse(*failure), nil
	}
	key := target.deploymentTarget()
	variantTarget := key
	variantTarget.variant = deref(params.Variant)
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	id := s.fake.deploymentID(variantTarget)
	var existing *gen.ExistingDeployment
	if stored := store.gcp.byNaturalKey(key.naturalKey); stored != nil && params.Variant == nil {
		id = stored.item.ID
		existing = &gen.ExistingDeployment{ID: id, Status: stored.item.Status, CreatedVia: stored.item.CreatedVia}
	}
	values := gen.GetGcpOnboarding200JSONResponse{
		DeploymentID:             id,
		ExistingDeployment:       existing,
		SessionBinding:           s.fake.GcpSessionBinding(id),
		ServiceAccountID:         gcpServiceAccountID(id),
		ServiceAccountEmail:      s.fake.GcpServiceAccountEmail(id, target.hostProject),
		ActPrincipal:             s.fake.GcpActPrincipal(id),
		WorkloadIdentityPool:     GcpWorkloadIdentityPool,
		WorkloadIdentityProvider: GcpWorkloadIdentityPool + "/providers/" + gcpWorkloadProvider,
		PredefinedRoles:          []string{"roles/browser", "roles/iam.securityReviewer"},
		CustomRolePermissions:    []string{"storage.buckets.getIamPolicy", "cloudfunctions.functions.getIamPolicy"},
	}
	if !store.unpublished {
		source, version := GcpModuleSource, ModuleVersion
		values.ModuleSource, values.ModuleVersion = &source, &version
	}
	return values, nil
}

func (s *apiServer) CreateGcpDeployment(ctx context.Context, req gen.CreateGcpDeploymentRequestObject) (gen.CreateGcpDeploymentResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.CreateGcpDeployment403JSONResponse{Body: featureDisabled()}, nil
	}
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	body := *req.Body
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	store.gcp.recordBody(ctx)
	key := req.Params.IdempotencyKey
	if previous, ok := store.gcp.idempotency[key]; ok {
		if previous.body != string(raw) {
			return gen.CreateGcpDeployment422JSONResponse(envelope(gen.ErrorEnvelopeErrorCodeIdempotencyMismatch, "Idempotency key reused")), nil
		}
		return gen.CreateGcpDeployment201JSONResponse{Body: previous.response, Headers: gen.CreateGcpDeployment201ResponseHeaders{ETag: previous.etag}}, nil
	}
	target, failure := gcpTargetOf(body.ProjectID, body.OrganizationID, body.ServiceAccountProjectID)
	if failure != nil {
		return gen.CreateGcpDeployment400JSONResponse(*failure), nil
	}
	if failure = gcpGroupsOfferedForScope(body.Groups, target.scope); failure != nil {
		return gen.CreateGcpDeployment400JSONResponse(*failure), nil
	}
	if body.DeploymentID != s.fake.deploymentID(target.deploymentTarget()) {
		return gen.CreateGcpDeployment400JSONResponse(invalid("deploymentId", "not_derived_for_target")), nil
	}
	if existing := store.gcp.byNaturalKey(target.deploymentTarget().naturalKey); existing != nil {
		e := envelope(gen.ErrorEnvelopeErrorCodeAlreadyExists, "A deployment for this target already exists")
		details := map[string]any{"deploymentId": existing.item.ID}
		e.Error.Details = &details
		return gen.CreateGcpDeployment409JSONResponse{Body: e}, nil
	}
	stored := s.fake.newGcpDeployment(body, target)
	if failure = stored.applyGroups(body.Groups); failure != nil {
		return gen.CreateGcpDeployment400JSONResponse(*failure), nil
	}
	if verdict, ok := store.nextFailure(deref(stored.item.ServiceAccountEmail)); ok {
		return gen.CreateGcpDeployment422JSONResponse(verificationFailed(gcpServiceAccount, verdict)), nil
	}
	store.gcp.byID[stored.item.ID] = stored
	rendered := stored.render()
	store.gcp.idempotency[key] = idempotentGcpDeployment{body: string(raw), response: rendered, etag: stored.etag()}
	return gen.CreateGcpDeployment201JSONResponse{Body: rendered, Headers: gen.CreateGcpDeployment201ResponseHeaders{ETag: stored.etag()}}, nil
}

func (f *Fake) newGcpDeployment(body gen.GcpDeploymentCreate, target gcpTarget) *storedGcpDeployment {
	method := gen.GcpDeploymentMethodTerraform
	if body.DeploymentMethod != nil {
		method = *body.DeploymentMethod
	}
	host := target.hostProject
	email := f.GcpServiceAccountEmail(body.DeploymentID, host)
	binding := f.GcpSessionBinding(body.DeploymentID)
	principal := f.GcpActPrincipal(body.DeploymentID)
	provider := GcpWorkloadIdentityPool + "/providers/" + gcpWorkloadProvider
	item := gen.GcpDeployment{
		ID:                       body.DeploymentID,
		Name:                     target.targetID,
		Tags:                     map[string]string{},
		ServiceAccountProjectID:  &host,
		ServiceAccountEmail:      &email,
		WorkloadIdentityProvider: &provider,
		SessionBinding:           &binding,
		ActPrincipal:             &principal,
		DeploymentMethod:         method,
		Status:                   gen.DeploymentStatusActive,
		Warnings:                 []gen.DeploymentWarning{},
		ConsoleURL:               consoleURL(body.DeploymentID),
		CreatedVia:               deploymentSource(gen.DeploymentChangeSourceAPI),
		CreatedAt:                f.now().UTC(),
	}
	if target.scope == gen.DeploymentScopeOrganization {
		item.OrganizationID = &target.targetID
	} else {
		item.ProjectID = &target.targetID
	}
	if body.Name != nil {
		item.Name = *body.Name
	}
	if body.Tags != nil {
		item.Tags = *body.Tags
	}
	if body.DeletionProtection != nil {
		item.DeletionProtection = *body.DeletionProtection
	}
	stored := &storedGcpDeployment{item: item, groups: map[gen.GcpPermissionGroupStatusKey]*gcpGroup{}}
	for _, key := range gcpGroupKeys {
		stored.groups[key] = &gcpGroup{status: gen.PermissionGroupStatusCantCheck}
	}
	stored.groups[gen.GcpPermissionGroupStatusKeyAccessMap].on = true
	stored.groups[gen.GcpPermissionGroupStatusKeyAdminActivityLogs].on = target.scope == gen.DeploymentScopeOrganization
	return stored
}

func (s *storedGcpDeployment) scope() gen.DeploymentScope {
	if s.item.OrganizationID != nil {
		return gen.DeploymentScopeOrganization
	}
	return gen.DeploymentScopeProject
}

func (s *storedGcpDeployment) render() gen.GcpDeployment {
	item := s.item
	groups := []gen.GcpPermissionGroupStatus{}
	for _, key := range gcpGroupKeys {
		if s.scope() == gen.DeploymentScopeProject && key != gen.GcpPermissionGroupStatusKeyAccessMap {
			continue
		}
		group := s.groups[key]
		status := group.status
		if !group.on {
			status = gen.PermissionGroupStatusTurnedOff
		}
		groups = append(groups, gen.GcpPermissionGroupStatus{Key: key, On: group.on, Status: status})
	}
	item.PermissionGroups = &groups
	return item
}

type gcpGroupInput struct {
	key gen.GcpPermissionGroupStatusKey
	on  bool
}

func gcpGroupInputs(groups *gen.GcpPermissionGroupsInput) []gcpGroupInput {
	if groups == nil {
		return nil
	}
	var inputs []gcpGroupInput
	if groups.AccessMap != nil {
		inputs = append(inputs, gcpGroupInput{gen.GcpPermissionGroupStatusKeyAccessMap, groups.AccessMap.On})
	}
	if groups.AdminActivityLogs != nil {
		inputs = append(inputs, gcpGroupInput{gen.GcpPermissionGroupStatusKeyAdminActivityLogs, groups.AdminActivityLogs.On})
	}
	if groups.DataAccessLogs != nil {
		inputs = append(inputs, gcpGroupInput{gen.GcpPermissionGroupStatusKeyDataAccessLogs, groups.DataAccessLogs.On})
	}
	if groups.WorkspaceDirectory != nil {
		inputs = append(inputs, gcpGroupInput{gen.GcpPermissionGroupStatusKeyWorkspaceDirectory, groups.WorkspaceDirectory.On})
	}
	return inputs
}

func gcpGroupsOfferedForScope(groups *gen.GcpPermissionGroupsInput, scope gen.DeploymentScope) *gen.ErrorEnvelope {
	for _, input := range gcpGroupInputs(groups) {
		if scope == gen.DeploymentScopeProject && input.key != gen.GcpPermissionGroupStatusKeyAccessMap {
			e := invalid("groups."+string(input.key), "not_available_for_scope")
			return &e
		}
	}
	return nil
}

func (s *storedGcpDeployment) applyGroups(groups *gen.GcpPermissionGroupsInput) *gen.ErrorEnvelope {
	next := map[gen.GcpPermissionGroupStatusKey]bool{}
	for key, group := range s.groups {
		next[key] = group.on
	}
	for _, input := range gcpGroupInputs(groups) {
		if input.key == gen.GcpPermissionGroupStatusKeyAccessMap && !input.on {
			e := invalid("groups.access_map", "always_on")
			return &e
		}
		next[input.key] = input.on
	}
	if next[gen.GcpPermissionGroupStatusKeyDataAccessLogs] && !next[gen.GcpPermissionGroupStatusKeyAdminActivityLogs] {
		e := invalid("groups.data_access_logs", "needs_admin_activity_logs")
		return &e
	}
	for key, on := range next {
		s.groups[key].on = on
	}
	return nil
}

func (s *apiServer) GetGcpDeployment(_ context.Context, req gen.GetGcpDeploymentRequestObject) (gen.GetGcpDeploymentResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.GetGcpDeployment403JSONResponse{Body: featureDisabled()}, nil
	}
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	stored, ok := store.gcp.byID[req.ID]
	if !ok {
		return gen.GetGcpDeployment404JSONResponse(envelope(gen.ErrorEnvelopeErrorCodeNotFound, "Not found")), nil
	}
	return gen.GetGcpDeployment200JSONResponse{Body: stored.render(), Headers: gen.GetGcpDeployment200ResponseHeaders{ETag: stored.etag()}}, nil
}

func (s *apiServer) UpdateGcpDeployment(ctx context.Context, req gen.UpdateGcpDeploymentRequestObject) (gen.UpdateGcpDeploymentResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.UpdateGcpDeployment403JSONResponse{Body: featureDisabled()}, nil
	}
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	stored, ok := store.gcp.byID[req.ID]
	if !ok {
		return gen.UpdateGcpDeployment404JSONResponse(envelope(gen.ErrorEnvelopeErrorCodeNotFound, "Not found")), nil
	}
	store.gcp.recordBody(ctx)
	store.gcp.applyPendingChange(stored)
	if req.Params.IfMatch != stored.etag() {
		return gen.UpdateGcpDeployment412JSONResponse(envelope(gen.ErrorEnvelopeErrorCodePreconditionFailed, "The resource changed since it was read")), nil
	}
	patch := *req.Body
	if failure := gcpGroupsOfferedForScope(patch.Groups, stored.scope()); failure != nil {
		return gen.UpdateGcpDeployment400JSONResponse(*failure), nil
	}
	if failure := stored.applyGroups(patch.Groups); failure != nil {
		return gen.UpdateGcpDeployment400JSONResponse(*failure), nil
	}
	item := &stored.item
	if patch.Name != nil {
		item.Name = *patch.Name
	}
	if patch.Tags != nil {
		item.Tags = *patch.Tags
	}
	if patch.DeletionProtection != nil {
		item.DeletionProtection = *patch.DeletionProtection
	}
	if patch.DeploymentMethod != nil {
		item.DeploymentMethod = *patch.DeploymentMethod
	}
	stored.version++
	return gen.UpdateGcpDeployment200JSONResponse{Body: stored.render(), Headers: gen.UpdateGcpDeployment200ResponseHeaders{ETag: stored.etag()}}, nil
}

func (s *apiServer) VerifyGcpDeployment(_ context.Context, req gen.VerifyGcpDeploymentRequestObject) (gen.VerifyGcpDeploymentResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.VerifyGcpDeployment403JSONResponse{Body: featureDisabled()}, nil
	}
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	stored, ok := store.gcp.byID[req.ID]
	if !ok {
		return gen.VerifyGcpDeployment404JSONResponse(envelope(gen.ErrorEnvelopeErrorCodeNotFound, "Not found")), nil
	}
	if req.Params.IfMatch != stored.etag() {
		return gen.VerifyGcpDeployment412JSONResponse(envelope(gen.ErrorEnvelopeErrorCodePreconditionFailed, "The resource changed since it was read")), nil
	}
	if verdict, ok := store.nextFailure(deref(stored.item.ServiceAccountEmail)); ok {
		return gen.VerifyGcpDeployment422JSONResponse(verificationFailed(gcpServiceAccount, verdict)), nil
	}
	stored.item.Status, stored.item.ErrorCode, stored.item.ErrorMessage = gen.DeploymentStatusActive, nil, nil
	stored.version++
	return gen.VerifyGcpDeployment200JSONResponse{Body: stored.render(), Headers: gen.VerifyGcpDeployment200ResponseHeaders{ETag: stored.etag()}}, nil
}

func (s *apiServer) DeleteGcpDeployment(_ context.Context, req gen.DeleteGcpDeploymentRequestObject) (gen.DeleteGcpDeploymentResponseObject, error) {
	if s.gcpPreviewDisabled() {
		return gen.DeleteGcpDeployment403JSONResponse{Body: featureDisabled()}, nil
	}
	store := s.fake.deployments
	store.mu.Lock()
	defer store.mu.Unlock()
	stored, ok := store.gcp.byID[req.ID]
	if !ok {
		return gen.DeleteGcpDeployment404JSONResponse(envelope(gen.ErrorEnvelopeErrorCodeNotFound, "Not found")), nil
	}
	if req.Params.IfMatch != nil && *req.Params.IfMatch != stored.etag() {
		return gen.DeleteGcpDeployment412JSONResponse(envelope(gen.ErrorEnvelopeErrorCodePreconditionFailed, "The resource changed since it was read")), nil
	}
	if stored.item.DeletionProtection {
		return gen.DeleteGcpDeployment409JSONResponse{Body: envelope(gen.ErrorEnvelopeErrorCodeDeletionProtected, "Deletion protection is on")}, nil
	}
	delete(store.gcp.byID, req.ID)
	cleanup := []gen.CleanupItem{{
		Resource:    "service account " + deref(stored.item.ServiceAccountEmail),
		Description: "Its role bindings still grant Act read access. Remove them, or keep them to connect again later.",
	}}
	return gen.DeleteGcpDeployment200JSONResponse{ID: req.ID, CleanupRequired: cleanup}, nil
}

func (g *gcpDeployments) applyPendingChange(stored *storedGcpDeployment) {
	change, ok := g.pending[stored.item.ID]
	if !ok {
		return
	}
	delete(g.pending, stored.item.ID)
	change(&stored.item)
	stored.version++
}

func (g *gcpDeployments) byNaturalKey(key string) *storedGcpDeployment {
	for _, stored := range g.byID {
		if stored.naturalKey() == key {
			return stored
		}
	}
	return nil
}

func (s *storedGcpDeployment) naturalKey() string {
	return gcpTarget{scope: s.scope(), targetID: deref(s.item.OrganizationID) + deref(s.item.ProjectID)}.deploymentTarget().naturalKey
}

func (s *storedGcpDeployment) etag() string {
	return versionedETag(s.item.ID, s.version)
}

func (s *storedGcpDeployment) summary() gen.DeploymentSummary {
	return gen.DeploymentSummary{
		ID:                 s.item.ID,
		Cloud:              gen.CloudGcp,
		Name:               s.item.Name,
		Scope:              s.scope(),
		Targets:            slices.DeleteFunc([]string{deref(s.item.OrganizationID), deref(s.item.ProjectID)}, func(target string) bool { return target == "" }),
		Status:             s.item.Status,
		UpdateAvailable:    s.item.UpdateAvailable,
		DeletionProtection: s.item.DeletionProtection,
		Tags:               s.item.Tags,
		CreatedAt:          s.item.CreatedAt,
	}
}

func (g *gcpDeployments) recordBody(ctx context.Context) {
	if raw, ok := ctx.Value(rawBodyKey{}).([]byte); ok {
		g.bodies = append(g.bodies, string(raw))
	}
}

func (f *Fake) GcpRequestBodies() []string {
	f.deployments.mu.Lock()
	defer f.deployments.mu.Unlock()
	return slices.Clone(f.deployments.gcp.bodies)
}
