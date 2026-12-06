package gcp_kms_emulator_test

import (
	"context"
	"testing"
	"time"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// TestDestroyScheduledDuration_OverGRPC checks that CreateCryptoKey honors
// destroy_scheduled_duration, that destruction is scheduled by it, and that
// it is validated and immutable, as in Cloud KMS.
func TestDestroyScheduledDuration_OverGRPC(t *testing.T) {
	client, ring := pqcSetup(t, "destroy-duration-ring")
	ctx := context.Background()

	key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      ring,
		CryptoKeyId: "short",
		CryptoKey: &kmspb.CryptoKey{
			Purpose:                  kmspb.CryptoKey_ENCRYPT_DECRYPT,
			DestroyScheduledDuration: durationpb.New(36 * time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("CreateCryptoKey: %v", err)
	}
	if got := key.DestroyScheduledDuration.AsDuration(); got != 36*time.Hour {
		t.Fatalf("destroy_scheduled_duration = %v, want 36h", got)
	}

	before := time.Now()
	version, err := client.DestroyCryptoKeyVersion(ctx, &kmspb.DestroyCryptoKeyVersionRequest{Name: key.Primary.Name})
	if err != nil {
		t.Fatalf("DestroyCryptoKeyVersion: %v", err)
	}
	want := before.Add(36 * time.Hour)
	if d := version.DestroyTime.AsTime().Sub(want); d < 0 || d > time.Minute {
		t.Fatalf("destroy_time = %v, want about %v", version.DestroyTime.AsTime(), want)
	}
	got, err := client.GetCryptoKeyVersion(ctx, &kmspb.GetCryptoKeyVersionRequest{Name: key.Primary.Name})
	if err != nil {
		t.Fatalf("GetCryptoKeyVersion: %v", err)
	}
	if got.State != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED || got.DestroyTime == nil {
		t.Fatalf("GetCryptoKeyVersion: state %v destroy_time %v", got.State, got.DestroyTime)
	}

	_, err = client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      ring,
		CryptoKeyId: "too-short",
		CryptoKey:   &kmspb.CryptoKey{Purpose: kmspb.CryptoKey_ENCRYPT_DECRYPT, DestroyScheduledDuration: durationpb.New(time.Hour)},
	})
	requireCode(t, err, codes.InvalidArgument)

	_, err = client.UpdateCryptoKey(ctx, &kmspb.UpdateCryptoKeyRequest{
		CryptoKey:  &kmspb.CryptoKey{Name: key.Name, DestroyScheduledDuration: durationpb.New(48 * time.Hour)},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"destroy_scheduled_duration"}},
	})
	requireCode(t, err, codes.InvalidArgument)
}
