package secretprovider

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
)

func TestMockProviderValidateRef(t *testing.T) {
	p := NewMockProvider()
	ctx := context.Background()

	tests := []struct {
		name    string
		uri     string
		wantErr bool
	}{
		{name: "valid 3-segment path", uri: "openbao://secret/uat/payments-db#password"},
		{name: "valid kv v2 path", uri: "openbao://secret/data/payments/uat/payments-db#password"},
		{name: "empty uri", uri: "", wantErr: true},
		{name: "wrong scheme", uri: "vault://secret/uat/payments-db#password", wantErr: true},
		{name: "embedded credentials rejected", uri: "openbao://user:pass@secret/uat/db#password", wantErr: true},
		{name: "query params rejected", uri: "openbao://secret/uat/db?version=1#password", wantErr: true},
		{name: "missing mount host", uri: "openbao:///uat/db#password", wantErr: true},
		{name: "missing target segment", uri: "openbao://secret/uat#password", wantErr: true},
		{name: "path traversal rejected", uri: "openbao://secret/uat/../prod/db#password", wantErr: true},
		{name: "missing fragment rejected", uri: "openbao://secret/uat/payments-db", wantErr: true},
		{name: "empty fragment rejected", uri: "openbao://secret/uat/payments-db#", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.ValidateRef(ctx, tt.uri)
			if tt.wantErr {
				if !apperror.HasCode(err, apperror.CodeValidationFailed) {
					t.Fatalf("expected validation error for %q, got %v", tt.uri, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error for %q, got %v", tt.uri, err)
			}
		})
	}
}

func TestMockProviderResolveAndRotateDeterminism(t *testing.T) {
	p := NewMockProvider()
	ctx := context.Background()
	uri := "openbao://secret/uat/payments-db#password"

	res1, err := p.ResolveSecret(ctx, uri, 1)
	if err != nil {
		t.Fatalf("resolve v1: %v", err)
	}
	res1Again, err := p.ResolveSecret(ctx, uri, 1)
	if err != nil {
		t.Fatalf("resolve v1 again: %v", err)
	}
	if res1.Value.Expose() != res1Again.Value.Expose() || res1.Version != 1 {
		t.Fatalf("expected deterministic v1 secret, got %+v vs %+v", res1, res1Again)
	}

	v2, err := p.RotateSecret(ctx, uri, map[string]string{"current_version": "1"})
	if err != nil {
		t.Fatalf("rotate to v2: %v", err)
	}
	if v2 != 2 {
		t.Fatalf("expected version 2, got %d", v2)
	}

	res2, err := p.ResolveSecret(ctx, uri, 1)
	if err != nil {
		t.Fatalf("resolve after rotation: %v", err)
	}
	if res2.Version != 2 || res2.Value.Expose() == res1.Value.Expose() {
		t.Fatalf("expected resolved secret version 2 with new value, got %+v", res2)
	}
}

func TestMockProviderConcurrentRotations(t *testing.T) {
	p := NewMockProvider()
	ctx := context.Background()
	uri := "openbao://secret/prod/payments-db#password"

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if _, err := p.RotateSecret(ctx, uri, nil); err != nil {
				t.Errorf("concurrent rotate failed: %v", err)
			}
		}()
	}
	wg.Wait()

	res, err := p.ResolveSecret(ctx, uri, 1)
	if err != nil {
		t.Fatalf("resolve after concurrent rotations: %v", err)
	}
	if res.Version != workers+1 {
		t.Fatalf("expected version %d, got %d", workers+1, res.Version)
	}
}

func TestMockProviderDynamicLeaseLifecycle(t *testing.T) {
	p := NewMockProvider()
	ctx := context.Background()
	uri := "openbao://secret/prod/payments-db#password"

	if _, err := p.IssueDynamicLease(ctx, uri, 0); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for non-positive TTL, got %v", err)
	}

	lease, err := p.IssueDynamicLease(ctx, uri, 30*time.Minute)
	if err != nil {
		t.Fatalf("issue dynamic lease: %v", err)
	}
	if lease.LeaseID == "" || lease.Username == "" || lease.Password.IsEmpty() || !lease.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("unexpected lease: %+v", lease)
	}

	if err := p.RevokeLease(ctx, lease.LeaseID); err != nil {
		t.Fatalf("revoke lease: %v", err)
	}

	if err := p.RevokeLease(ctx, lease.LeaseID); !apperror.HasCode(err, apperror.CodeNotFound) {
		t.Fatalf("expected not found after revoking lease twice, got %v", err)
	}
}
