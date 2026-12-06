package storage

import (
	"strings"
	"testing"
	"time"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// fakeClock is a settable clock for Storage.now.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

const destroyTestRing = "projects/p/locations/global/keyRings/destroy"

func newDestroyTestStorage(t *testing.T, clock *fakeClock) *Storage {
	t.Helper()
	s := NewStorage()
	s.now = clock.now
	if _, err := s.CreateKeyRing(destroyTestRing); err != nil {
		t.Fatalf("CreateKeyRing: %v", err)
	}
	return s
}

func createSigningKey(t *testing.T, s *Storage, id string, opts ...CryptoKeyOptions) string {
	t.Helper()
	key, err := s.CreateCryptoKey(destroyTestRing, id, kmspb.CryptoKey_ASYMMETRIC_SIGN,
		&kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}, nil, opts...)
	if err != nil {
		t.Fatalf("CreateCryptoKey(%s): %v", id, err)
	}
	return key.Primary.Name
}

func TestDestroy_CompletesAfterScheduledDuration(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newDestroyTestStorage(t, clock)
	version := createSigningKey(t, s, "k", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(48 * time.Hour)})

	scheduled, err := s.DestroyCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("DestroyCryptoKeyVersion: %v", err)
	}
	wantDestroy := clock.t.Add(48 * time.Hour)
	if got := scheduled.DestroyTime.AsTime(); !got.Equal(wantDestroy) {
		t.Fatalf("destroy_time = %v, want %v (the key's 48h duration)", got, wantDestroy)
	}

	clock.t = wantDestroy.Add(-time.Second)
	got, err := s.GetCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED || !got.DestroyTime.AsTime().Equal(wantDestroy) {
		t.Fatalf("before the destroy time: state %v destroy_time %v", got.State, got.DestroyTime.AsTime())
	}

	clock.t = wantDestroy
	got, err = s.GetCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DESTROYED {
		t.Fatalf("at the destroy time: state = %v, want DESTROYED", got.State)
	}
	if !got.DestroyEventTime.AsTime().Equal(wantDestroy) {
		t.Fatalf("destroy_event_time = %v, want %v", got.DestroyEventTime.AsTime(), wantDestroy)
	}

	_, stored := s.findKeyAndVersion(version)
	if stored.AsymmetricKey != nil || stored.SymmetricKey != nil || stored.HMACKey != nil {
		t.Fatal("key material was kept after destruction")
	}

	if _, err := s.RestoreCryptoKeyVersion(version); err == nil {
		t.Fatal("restoring a destroyed version succeeded")
	}
	_, _, err = s.GetPublicKey(version)
	if _, ok := err.(*ErrFailedPrecondition); !ok || !strings.Contains(err.Error(), "DESTROYED") {
		t.Fatalf("GetPublicKey on a destroyed version: %v, want FAILED_PRECONDITION naming DESTROYED", err)
	}
	if _, err := s.AsymmetricSign(version, nil, "", []byte("x")); err == nil {
		t.Fatal("signing with a destroyed version succeeded")
	}
}

func TestDestroy_RestoreClearsDestroyTime(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newDestroyTestStorage(t, clock)
	version := createSigningKey(t, s, "k")

	scheduled, err := s.DestroyCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("DestroyCryptoKeyVersion: %v", err)
	}
	if got, want := scheduled.DestroyTime.AsTime(), clock.t.Add(30*24*time.Hour); !got.Equal(want) {
		t.Fatalf("default destroy_time = %v, want %v", got, want)
	}
	restored, err := s.RestoreCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("RestoreCryptoKeyVersion: %v", err)
	}
	if restored.State != kmspb.CryptoKeyVersion_DISABLED || restored.DestroyTime != nil {
		t.Fatalf("restored: state %v destroy_time %v, want DISABLED and no destroy time", restored.State, restored.DestroyTime)
	}

	// The old destroy time passing no longer destroys it.
	clock.t = clock.t.Add(31 * 24 * time.Hour)
	got, err := s.GetCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DISABLED {
		t.Fatalf("state = %v, want DISABLED", got.State)
	}
}

func TestDestroy_PersistsAndCompletesOnRestore(t *testing.T) {
	dataDir := t.TempDir()
	clock := &fakeClock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}

	original := NewStorage()
	original.now = clock.now
	if err := original.EnablePersistence(dataDir); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	if _, err := original.CreateKeyRing(destroyTestRing); err != nil {
		t.Fatalf("CreateKeyRing: %v", err)
	}
	version := createSigningKey(t, original, "k", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(24 * time.Hour)})
	if _, err := original.DestroyCryptoKeyVersion(version); err != nil {
		t.Fatalf("DestroyCryptoKeyVersion: %v", err)
	}

	// Restart after the destroy time: the version is destroyed on load.
	clock.t = clock.t.Add(25 * time.Hour)
	restored := NewStorage()
	restored.now = clock.now
	if err := restored.EnablePersistence(dataDir); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	got, err := restored.GetCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DESTROYED || got.DestroyEventTime == nil {
		t.Fatalf("after restart: state %v destroy_event_time %v, want DESTROYED with an event time", got.State, got.DestroyEventTime)
	}

	// And the destroyed state itself survives another restart.
	again := NewStorage()
	again.now = clock.now
	if err := again.EnablePersistence(dataDir); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	got, err = again.GetCryptoKeyVersion(version)
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DESTROYED || !got.DestroyEventTime.AsTime().Equal(clock.t.Add(-time.Hour)) {
		t.Fatalf("second restart: state %v destroy_event_time %v", got.State, got.DestroyEventTime.AsTime())
	}
}

func TestDestroyScheduledDuration_Validation(t *testing.T) {
	s := newDestroyTestStorage(t, &fakeClock{t: time.Now()})
	tests := []struct {
		name string
		opts CryptoKeyOptions
		ok   bool
	}{
		{"default", CryptoKeyOptions{}, true},
		{"minimum 24h", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(24 * time.Hour)}, true},
		{"maximum 120 days", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(120 * 24 * time.Hour)}, true},
		{"below 24h", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(23 * time.Hour)}, false},
		{"above 120 days", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(121 * 24 * time.Hour)}, false},
		{"negative", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(-time.Hour)}, false},
		{"import-only zero", CryptoKeyOptions{DestroyScheduledDuration: durationpb.New(0), ImportOnly: true}, true},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.CreateCryptoKey(destroyTestRing, "k"+string(rune('a'+i)), kmspb.CryptoKey_ENCRYPT_DECRYPT, nil, nil, tt.opts)
			if tt.ok && err != nil {
				t.Fatalf("CreateCryptoKey: %v", err)
			}
			if !tt.ok {
				if _, isInvalid := err.(*ErrInvalidArgument); !isInvalid {
					t.Fatalf("CreateCryptoKey error = %v, want ErrInvalidArgument", err)
				}
			}
		})
	}

	key, err := s.GetCryptoKey(destroyTestRing + "/cryptoKeys/ka")
	if err != nil {
		t.Fatalf("GetCryptoKey: %v", err)
	}
	if got := key.DestroyScheduledDuration.AsDuration(); got != 30*24*time.Hour {
		t.Fatalf("default destroy_scheduled_duration = %v, want 720h", got)
	}

	_, err = s.UpdateCryptoKey(key.Name, &kmspb.CryptoKey{DestroyScheduledDuration: durationpb.New(48 * time.Hour)},
		&fieldmaskpb.FieldMask{Paths: []string{"destroy_scheduled_duration"}})
	if _, isInvalid := err.(*ErrInvalidArgument); !isInvalid {
		t.Fatalf("UpdateCryptoKey of destroy_scheduled_duration: %v, want ErrInvalidArgument", err)
	}
}
