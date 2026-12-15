package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type memoryTelemetryRepo struct {
	heartbeats  map[string]InstanceHeartbeat
	rollouts    []ServiceRollout
	serviceName string
	changeMeta  *ChangeScopeMeta
}

func newMemoryTelemetryRepo() *memoryTelemetryRepo {
	return &memoryTelemetryRepo{
		heartbeats:  make(map[string]InstanceHeartbeat),
		rollouts:    make([]ServiceRollout, 0),
		serviceName: "Payment Service",
	}
}

func hbKey(envID, svcID uuid.UUID, instanceID string) string {
	return envID.String() + ":" + svcID.String() + ":" + instanceID
}

func (m *memoryTelemetryRepo) UpsertHeartbeat(_ context.Context, hb *InstanceHeartbeat) error {
	key := hbKey(hb.EnvironmentID, hb.ServiceID, hb.InstanceID)
	copied := *hb
	if existing, ok := m.heartbeats[key]; ok {
		copied.ID = existing.ID
		copied.StartedAt = existing.StartedAt
	} else if copied.ID == uuid.Nil {
		copied.ID = uuid.Must(uuid.NewV7())
	}
	copied.DeregisteredAt = nil
	m.heartbeats[key] = copied
	return nil
}

func (m *memoryTelemetryRepo) MarkInstanceDeregistered(_ context.Context, orgID, serviceID, envID uuid.UUID, instanceID string, now time.Time) error {
	key := hbKey(envID, serviceID, instanceID)
	hb, ok := m.heartbeats[key]
	if !ok || hb.OrganizationID != orgID {
		return nil
	}
	hb.DriftStatus = DriftDeregistered
	hb.DeregisteredAt = &now
	hb.LastSeenAt = now
	m.heartbeats[key] = hb
	return nil
}

func (m *memoryTelemetryRepo) ListActiveHeartbeats(_ context.Context, orgID, serviceID, envID uuid.UUID) ([]InstanceHeartbeat, error) {
	out := make([]InstanceHeartbeat, 0)
	for _, hb := range m.heartbeats {
		if hb.OrganizationID == orgID && hb.ServiceID == serviceID && hb.EnvironmentID == envID && hb.DriftStatus != DriftDeregistered {
			out = append(out, hb)
		}
	}
	return out, nil
}

func (m *memoryTelemetryRepo) UpdateHeartbeatDrift(_ context.Context, id uuid.UUID, status DriftStatus, reasons []DriftReason) error {
	for k, hb := range m.heartbeats {
		if hb.ID == id {
			hb.DriftStatus = status
			hb.DriftReasons = reasons
			m.heartbeats[k] = hb
			return nil
		}
	}
	return nil
}

func (m *memoryTelemetryRepo) SupersedeInProgressRollouts(_ context.Context, orgID, serviceID, envID uuid.UUID, now time.Time) error {
	for i := range m.rollouts {
		if m.rollouts[i].OrganizationID == orgID && m.rollouts[i].ServiceID == serviceID && m.rollouts[i].EnvironmentID == envID && m.rollouts[i].Status == RolloutInProgress {
			m.rollouts[i].Status = RolloutSuperseded
			m.rollouts[i].UpdatedAt = now
		}
	}
	return nil
}

func (m *memoryTelemetryRepo) CreateServiceRollout(_ context.Context, rollout *ServiceRollout) error {
	m.rollouts = append(m.rollouts, *rollout)
	return nil
}

func (m *memoryTelemetryRepo) GetInProgressRollout(_ context.Context, orgID, serviceID, envID uuid.UUID) (*ServiceRollout, error) {
	for i := len(m.rollouts) - 1; i >= 0; i-- {
		r := m.rollouts[i]
		if r.OrganizationID == orgID && r.ServiceID == serviceID && r.EnvironmentID == envID && r.Status == RolloutInProgress {
			copied := r
			return &copied, nil
		}
	}
	return nil, nil
}

func (m *memoryTelemetryRepo) UpdateServiceRollout(_ context.Context, rollout *ServiceRollout) error {
	for i := range m.rollouts {
		if m.rollouts[i].ID == rollout.ID {
			m.rollouts[i] = *rollout
			return nil
		}
	}
	return nil
}

func (m *memoryTelemetryRepo) GetServiceNameByID(_ context.Context, _, _ uuid.UUID) (string, error) {
	return m.serviceName, nil
}

func (m *memoryTelemetryRepo) GetChangeScopeMeta(_ context.Context, _, _, _ uuid.UUID) (*ChangeScopeMeta, error) {
	if m.changeMeta == nil {
		return nil, apperror.NotFound("change request")
	}
	return m.changeMeta, nil
}

func (m *memoryTelemetryRepo) ListRolloutsByChangeRequest(_ context.Context, orgID, projectID, changeID uuid.UUID) ([]ServiceRolloutView, error) {
	out := make([]ServiceRolloutView, 0)
	for _, r := range m.rollouts {
		if r.OrganizationID == orgID && r.ProjectID == projectID && r.ChangeRequestID == changeID {
			out = append(out, ServiceRolloutView{
				ServiceRollout:       r,
				ServiceSlug:          "payment-service",
				ServiceName:          m.serviceName,
				ProgressPercentage:   CalculateRolloutPercentage(r.UpdatedInstances, r.TotalInstances),
				DriftedInstancesList: make([]InstanceHeartbeat, 0),
			})
		}
	}
	return out, nil
}

func (m *memoryTelemetryRepo) MarkStaleHeartbeats(_ context.Context, cutoff time.Time) ([]StaleHeartbeatRef, error) {
	refs := make([]StaleHeartbeatRef, 0)
	for k, hb := range m.heartbeats {
		if (hb.DriftStatus == DriftInSync || hb.DriftStatus == DriftDrifted) && !hb.LastSeenAt.After(cutoff) {
			hb.DriftStatus = DriftStale
			m.heartbeats[k] = hb
			refs = append(refs, StaleHeartbeatRef{
				OrganizationID: hb.OrganizationID,
				ServiceID:      hb.ServiceID,
				EnvironmentID:  hb.EnvironmentID,
				InstanceID:     hb.InstanceID,
			})
		}
	}
	return refs, nil
}

func (m *memoryTelemetryRepo) ListStalledRolloutCandidates(_ context.Context, cutoff time.Time) ([]StalledRolloutCandidate, error) {
	candidates := make([]StalledRolloutCandidate, 0)
	for _, r := range m.rollouts {
		if r.Status == RolloutInProgress && !r.StartedAt.After(cutoff) && r.DriftedInstances > 0 {
			candidates = append(candidates, StalledRolloutCandidate{
				ServiceRollout:  r,
				ServiceSlug:     "payment-service",
				ServiceName:     m.serviceName,
				EnvironmentSlug: "uat",
			})
		}
	}
	return candidates, nil
}

func (m *memoryTelemetryRepo) MarkRolloutStalled(_ context.Context, rolloutID uuid.UUID, now time.Time) (bool, error) {
	for i := range m.rollouts {
		if m.rollouts[i].ID == rolloutID && m.rollouts[i].Status == RolloutInProgress {
			m.rollouts[i].Status = RolloutStalled
			m.rollouts[i].StalledAlertedAt = &now
			m.rollouts[i].UpdatedAt = now
			return true, nil
		}
	}
	return false, nil
}

func (m *memoryTelemetryRepo) PruneHistoricalHeartbeats(_ context.Context, cutoff time.Time) (int, error) {
	pruned := 0
	for k, hb := range m.heartbeats {
		if (hb.DriftStatus == DriftDeregistered || hb.DriftStatus == DriftStale) && !hb.LastSeenAt.After(cutoff) {
			delete(m.heartbeats, k)
			pruned++
		}
	}
	return pruned, nil
}

type fakeRuntimeReader struct {
	target *runtime.ResolvedTarget
	vv     runtime.VersionVector
}

func (f *fakeRuntimeReader) ResolveTarget(_ context.Context, _ uuid.UUID, _, _, _ string) (*runtime.ResolvedTarget, error) {
	return f.target, nil
}

func (f *fakeRuntimeReader) GetVersionVector(_ context.Context, _, _, _, _ uuid.UUID) (runtime.VersionVector, error) {
	return f.vv, nil
}

type fakeAuthorizer struct {
	allowed map[access.PermissionVerb]bool
}

func (f *fakeAuthorizer) Require(_ context.Context, _ access.Actor, verb access.PermissionVerb, _ access.Scope) error {
	if f.allowed[verb] {
		return nil
	}
	return apperror.Forbidden("forbidden")
}

type recordedOutbox struct {
	eventType string
	payload   map[string]any
}

type fakeOutbox struct {
	events []recordedOutbox
}

func (f *fakeOutbox) Enqueue(_ context.Context, _ uuid.UUID, _, _ *uuid.UUID, eventType string, payload map[string]any) error {
	f.events = append(f.events, recordedOutbox{eventType: eventType, payload: payload})
	return nil
}

func newTelemetryFixture() (*memoryTelemetryRepo, *fakeRuntimeReader, *fakeAuthorizer, *fakeOutbox, *Service, access.Actor) {
	orgID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb701")
	projID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb702")
	svcID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb703")
	envID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb704")
	userID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb706")

	repo := newMemoryTelemetryRepo()
	repo.changeMeta = &ChangeScopeMeta{
		EnvironmentID: envID,
		TargetType:    "SERVICE_CONFIG",
		TargetID:      svcID,
	}

	rtReader := &fakeRuntimeReader{
		target: &runtime.ResolvedTarget{
			OrganizationID:  orgID,
			ProjectID:       projID,
			ProjectSlug:     "core-banking",
			ServiceID:       svcID,
			ServiceSlug:     "payment-service",
			EnvironmentID:   envID,
			EnvironmentSlug: "uat",
		},
		vv: runtime.VersionVector{
			ConfigVersion:    14,
			ResourceVersions: map[string]int{"payments-db": 2},
			SecretVersions:   map[string]int{"DB_PASSWORD": 1},
		},
	}

	authz := &fakeAuthorizer{
		allowed: map[access.PermissionVerb]bool{
			access.VerbTelemetryWrite: true,
			access.VerbTelemetryRead:  true,
		},
	}

	outbox := &fakeOutbox{}
	svc := NewService(repo, rtReader, authz, outbox, nil)
	actor := access.Actor{UserID: userID, OrganizationID: orgID}
	return repo, rtReader, authz, outbox, svc, actor
}

func TestRolloutConvergenceAndCompletionOutbox(t *testing.T) {
	repo, rtReader, _, outbox, svc, actor := newTelemetryFixture()
	ctx := context.Background()

	resp1, err := svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-1",
		ClientType:             ClientSDKGo,
		ActiveConfigVersion:    14,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	})
	if err != nil || resp1.DriftStatus != DriftInSync || resp1.ReloadRequired {
		t.Fatalf("expected pod-1 IN_SYNC, got %+v err=%v", resp1, err)
	}

	_, err = svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-2",
		ClientType:             ClientSDKJS,
		ActiveConfigVersion:    14,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	})
	if err != nil {
		t.Fatalf("record pod-2 heartbeat: %v", err)
	}

	rtReader.vv.ConfigVersion = 15
	changeID := uuid.Must(uuid.NewV7())
	if err := svc.InitializeRolloutsForChange(ctx, ChangeRolloutInput{
		OrganizationID:   actor.OrganizationID,
		ProjectID:        rtReader.target.ProjectID,
		EnvironmentID:    rtReader.target.EnvironmentID,
		ChangeRequestID:  changeID,
		TargetType:       "SERVICE_CONFIG",
		TargetID:         rtReader.target.ServiceID,
		DirectServiceIDs: []uuid.UUID{rtReader.target.ServiceID},
	}); err != nil {
		t.Fatalf("InitializeRolloutsForChange: %v", err)
	}

	if len(repo.rollouts) != 1 || repo.rollouts[0].Status != RolloutInProgress || repo.rollouts[0].DriftedInstances != 2 {
		t.Fatalf("expected IN_PROGRESS rollout with 2 drifted instances, got %+v", repo.rollouts)
	}

	respPod1Old, err := svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-1",
		ClientType:             ClientSDKGo,
		ActiveConfigVersion:    14,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	})
	if err != nil || respPod1Old.DriftStatus != DriftDrifted || !respPod1Old.ReloadRequired {
		t.Fatalf("expected pod-1 DRIFTED with reload_required=true, got %+v err=%v", respPod1Old, err)
	}

	if _, err := svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-1",
		ClientType:             ClientSDKGo,
		ActiveConfigVersion:    15,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	}); err != nil {
		t.Fatalf("pod-1 updated heartbeat: %v", err)
	}

	if repo.rollouts[0].Status != RolloutInProgress || repo.rollouts[0].UpdatedInstances != 1 || repo.rollouts[0].DriftedInstances != 1 {
		t.Fatalf("expected 1/2 IN_PROGRESS, got %+v", repo.rollouts[0])
	}

	if _, err := svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-2",
		ClientType:             ClientSDKJS,
		ActiveConfigVersion:    15,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	}); err != nil {
		t.Fatalf("pod-2 updated heartbeat: %v", err)
	}

	if repo.rollouts[0].Status != RolloutCompleted || repo.rollouts[0].CompletedAt == nil || repo.rollouts[0].UpdatedInstances != 2 {
		t.Fatalf("expected rollout COMPLETED at 2/2, got %+v", repo.rollouts[0])
	}
	if len(outbox.events) != 1 || outbox.events[0].eventType != "rollout.completed" {
		t.Fatalf("expected 1 rollout.completed outbox event, got %+v", outbox.events)
	}

	progress, err := svc.GetChangeRolloutProgress(ctx, actor, rtReader.target.ProjectID, changeID)
	if err != nil || len(progress) != 1 || progress[0].ProgressPercentage != 100 {
		t.Fatalf("expected 100%% progress, got %+v err=%v", progress, err)
	}
}

func TestDeregisterCompletesRolloutWhenDriftedInstanceExits(t *testing.T) {
	repo, rtReader, _, outbox, svc, actor := newTelemetryFixture()
	ctx := context.Background()

	_, _ = svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "pod-1",
		ClientType:             ClientSDKGo,
		ActiveConfigVersion:    14,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	})
	_, _ = svc.RecordHeartbeat(ctx, actor, HeartbeatCmd{
		Project:                "core-banking",
		Service:                "payment-service",
		Environment:            "uat",
		InstanceID:             "cli-1",
		ClientType:             ClientCLI,
		ActiveConfigVersion:    13,
		ActiveResourceVersions: map[string]int{"payments-db": 2},
		ActiveSecretVersions:   map[string]int{"DB_PASSWORD": 1},
	})

	changeID := uuid.Must(uuid.NewV7())
	if err := svc.InitializeRolloutsForChange(ctx, ChangeRolloutInput{
		OrganizationID:   actor.OrganizationID,
		ProjectID:        rtReader.target.ProjectID,
		EnvironmentID:    rtReader.target.EnvironmentID,
		ChangeRequestID:  changeID,
		TargetType:       "SERVICE_CONFIG",
		TargetID:         rtReader.target.ServiceID,
		DirectServiceIDs: []uuid.UUID{rtReader.target.ServiceID},
	}); err != nil {
		t.Fatalf("InitializeRolloutsForChange: %v", err)
	}

	if err := svc.DeregisterInstance(ctx, actor, DeregisterCmd{
		Project:     "core-banking",
		Service:     "payment-service",
		Environment: "uat",
		InstanceID:  "cli-1",
	}); err != nil {
		t.Fatalf("DeregisterInstance: %v", err)
	}

	if repo.rollouts[0].Status != RolloutCompleted || repo.rollouts[0].TotalInstances != 1 || repo.rollouts[0].UpdatedInstances != 1 {
		t.Fatalf("expected rollout COMPLETED after drifted cli-1 deregistered, got %+v", repo.rollouts[0])
	}
	if len(outbox.events) != 1 || outbox.events[0].eventType != "rollout.completed" {
		t.Fatalf("expected rollout.completed event, got %+v", outbox.events)
	}
}

func TestTelemetryHandlerHTTPResponses(t *testing.T) {
	_, rtReader, authz, _, svc, actor := newTelemetryFixture()
	handler := NewHandler(svc)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/heartbeat", bytes.NewBufferString(`{}`)))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without actor, got %d", unauthRec.Code)
	}

	hbBody := `{"project":"core-banking","service":"payment-service","environment":"uat","instance_id":"pod-9","client_type":"SDK_JAVA","active_config_version":14,"active_resource_versions":{"payments-db":2},"active_secret_versions":{"DB_PASSWORD":1}}`
	hbReq := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/heartbeat", bytes.NewBufferString(hbBody))
	hbReq = hbReq.WithContext(access.WithActor(hbReq.Context(), actor))
	hbRec := httptest.NewRecorder()
	mux.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on heartbeat, got %d (%s)", hbRec.Code, hbRec.Body.String())
	}

	var hbEnvelope struct {
		Data HeartbeatResponse `json:"data"`
	}
	if err := json.Unmarshal(hbRec.Body.Bytes(), &hbEnvelope); err != nil {
		t.Fatalf("decode heartbeat response: %v", err)
	}
	if hbEnvelope.Data.DriftStatus != DriftInSync || hbEnvelope.Data.LatestETag == "" {
		t.Fatalf("unexpected heartbeat response: %+v", hbEnvelope.Data)
	}

	fleetReq := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+rtReader.target.ProjectID.String()+"/services/payment-service/fleet?env=uat", nil)
	fleetReq = fleetReq.WithContext(access.WithActor(fleetReq.Context(), actor))
	fleetRec := httptest.NewRecorder()
	mux.ServeHTTP(fleetRec, fleetReq)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on fleet summary, got %d (%s)", fleetRec.Code, fleetRec.Body.String())
	}

	authz.allowed[access.VerbTelemetryWrite] = false
	deniedReq := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/deregister", bytes.NewBufferString(`{"project":"core-banking","service":"payment-service","environment":"uat","instance_id":"pod-9"}`))
	deniedReq = deniedReq.WithContext(access.WithActor(deniedReq.Context(), actor))
	deniedRec := httptest.NewRecorder()
	mux.ServeHTTP(deniedRec, deniedReq)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when lacking telemetry.write, got %d", deniedRec.Code)
	}

	authz.allowed[access.VerbTelemetryWrite] = true
	deregReq := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/deregister", bytes.NewBufferString(`{"project":"core-banking","service":"payment-service","environment":"uat","instance_id":"pod-9"}`))
	deregReq = deregReq.WithContext(access.WithActor(deregReq.Context(), actor))
	deregRec := httptest.NewRecorder()
	mux.ServeHTTP(deregRec, deregReq)
	if deregRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on deregister, got %d", deregRec.Code)
	}
}
