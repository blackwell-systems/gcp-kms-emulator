// destroy.go schedules and completes key version destruction: the destroy
// scheduled duration each key carries, and the move from DESTROY_SCHEDULED
// to DESTROYED once a version's destroy time passes.
package storage

import (
	"fmt"
	"log"
	"time"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Bounds Cloud KMS documents for a key's destroy_scheduled_duration.
// Import-only keys may use a minimum of zero.
const (
	defaultDestroyScheduledDuration = 30 * 24 * time.Hour
	minDestroyScheduledDuration     = 24 * time.Hour
	maxDestroyScheduledDuration     = 120 * 24 * time.Hour
)

// CryptoKeyOptions carries the optional CreateCryptoKey settings.
type CryptoKeyOptions struct {
	// DestroyScheduledDuration is how long versions of the key stay
	// DESTROY_SCHEDULED before they are destroyed. Nil means 30 days.
	DestroyScheduledDuration *durationpb.Duration
	// ImportOnly marks a key that only accepts imported versions; it lowers
	// the minimum destroy scheduled duration to zero.
	ImportOnly bool
}

// destroyScheduledDuration validates a requested destroy scheduled
// duration and returns the one to store.
func destroyScheduledDuration(opts CryptoKeyOptions) (*durationpb.Duration, error) {
	if opts.DestroyScheduledDuration == nil {
		return durationpb.New(defaultDestroyScheduledDuration), nil
	}
	if err := opts.DestroyScheduledDuration.CheckValid(); err != nil {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("crypto_key.destroy_scheduled_duration is invalid: %v", err)}
	}
	d := opts.DestroyScheduledDuration.AsDuration()
	minimum := minDestroyScheduledDuration
	if opts.ImportOnly {
		minimum = 0
	}
	if d < minimum || d > maxDestroyScheduledDuration {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("crypto_key.destroy_scheduled_duration must be between %v and %v, got %v", minimum, maxDestroyScheduledDuration, d)}
	}
	return durationpb.New(d), nil
}

// clock returns the current time, from s.now when a test sets it.
func (s *Storage) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// lock takes the write lock and completes any destruction that is due.
func (s *Storage) lock() {
	s.mu.Lock()
	s.expireLocked()
}

// rlock takes the read lock, first completing any destruction that is due.
// It only takes the write lock when a version's destroy time has passed.
func (s *Storage) rlock() {
	s.mu.RLock()
	if !s.expiryDue() {
		return
	}
	s.mu.RUnlock()
	s.mu.Lock()
	s.expireLocked()
	s.mu.Unlock()
	s.mu.RLock()
}

// expiryDue reports whether some version's destroy time has passed. Callers
// must hold s.mu.
func (s *Storage) expiryDue() bool {
	return !s.nextExpiry.IsZero() && !s.clock().Before(s.nextExpiry)
}

// scheduleExpiryLocked records that a version is due for destruction at t.
// Callers must hold the write lock.
func (s *Storage) scheduleExpiryLocked(t time.Time) {
	if s.nextExpiry.IsZero() || t.Before(s.nextExpiry) {
		s.nextExpiry = t
	}
}

// expireLocked destroys every DESTROY_SCHEDULED version whose destroy time
// has passed: it moves to DESTROYED, its key material is discarded, and its
// destroy event time is set. Callers must hold the write lock.
func (s *Storage) expireLocked() {
	if !s.expiryDue() {
		return
	}
	now := s.clock()
	var next time.Time
	changed := false
	for _, keyring := range s.keyrings {
		for _, cryptoKey := range keyring.CryptoKeys {
			for _, version := range cryptoKey.Versions {
				if version.State != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED {
					continue
				}
				if version.DestroyTime.After(now) {
					if next.IsZero() || version.DestroyTime.Before(next) {
						next = version.DestroyTime
					}
					continue
				}
				version.State = kmspb.CryptoKeyVersion_DESTROYED
				version.DestroyEventTime = version.DestroyTime
				version.SymmetricKey = nil
				version.AsymmetricKey = nil
				version.HMACKey = nil
				changed = true
			}
		}
	}
	s.nextExpiry = next
	if changed {
		if err := s.persistLocked(); err != nil {
			log.Printf("failed to save state after destroying key versions: %v", err)
		}
	}
}

// recomputeExpiryLocked sets nextExpiry from the stored versions, after
// state is restored from disk. Callers must hold the write lock.
func (s *Storage) recomputeExpiryLocked() {
	s.nextExpiry = time.Time{}
	for _, keyring := range s.keyrings {
		for _, cryptoKey := range keyring.CryptoKeys {
			for _, version := range cryptoKey.Versions {
				if version.State == kmspb.CryptoKeyVersion_DESTROY_SCHEDULED {
					s.scheduleExpiryLocked(version.DestroyTime)
				}
			}
		}
	}
}

// versionToProto converts a stored version to its proto form, with its
// destroy time while it is scheduled for destruction and its destroy event
// time once destroyed.
func versionToProto(v *StoredCryptoKeyVersion) *kmspb.CryptoKeyVersion {
	p := &kmspb.CryptoKeyVersion{
		Name:            v.Name,
		State:           v.State,
		CreateTime:      timestamppb.New(v.CreateTime),
		Algorithm:       v.Algorithm,
		ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
		GenerateTime:    timestamppb.New(v.CreateTime),
	}
	if !v.DestroyTime.IsZero() {
		p.DestroyTime = timestamppb.New(v.DestroyTime)
	}
	if !v.DestroyEventTime.IsZero() {
		p.DestroyEventTime = timestamppb.New(v.DestroyEventTime)
	}
	return p
}
