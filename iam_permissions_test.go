package gcp_kms_emulator_test

import (
	"bytes"
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"testing"

	iampb "cloud.google.com/go/iam/apiv1/iampb"
	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// permissionCheck is one TestIamPermissions call the fake IAM server saw.
type permissionCheck struct {
	Permission, Resource, Principal string
}

// fakeIAM is an in-process IAM policy server that records every permission
// check and allows everything except the permissions listed in deny.
type fakeIAM struct {
	iampb.UnimplementedIAMPolicyServer
	mu     sync.Mutex
	checks []permissionCheck
	deny   map[string]bool
}

func (f *fakeIAM) TestIamPermissions(ctx context.Context, req *iampb.TestIamPermissionsRequest) (*iampb.TestIamPermissionsResponse, error) {
	principal := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := md.Get("x-emulator-principal"); len(v) > 0 {
			principal = v[0]
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var granted []string
	for _, p := range req.Permissions {
		f.checks = append(f.checks, permissionCheck{p, req.Resource, principal})
		if !f.deny[p] {
			granted = append(granted, p)
		}
	}
	return &iampb.TestIamPermissionsResponse{Permissions: granted}, nil
}

func (f *fakeIAM) take() []permissionCheck {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.checks
	f.checks = nil
	return c
}

// startFakeIAM serves a fakeIAM on a local port and returns it with its address.
func startFakeIAM(t *testing.T) (*fakeIAM, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeIAM{deny: map[string]bool{}}
	srv := grpc.NewServer()
	iampb.RegisterIAMPolicyServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return f, lis.Addr().String()
}

// iamClient starts the emulator with IAM enforcement in mode against host.
func iamClient(t *testing.T, mode, host string) kmspb.KeyManagementServiceClient {
	t.Helper()
	t.Setenv("IAM_MODE", mode)
	t.Setenv("IAM_EMULATOR_HOST", host)
	_, lis, cleanup := setupTestServer(t)
	t.Cleanup(cleanup)
	conn, connCleanup := setupTestClient(t, lis)
	t.Cleanup(connCleanup)
	return kmspb.NewKeyManagementServiceClient(conn)
}

// TestIAM_MethodPermissions checks that every method asks the IAM emulator
// for the permission Cloud KMS documents for it, on the resource the method
// names, with the caller's principal.
func TestIAM_MethodPermissions(t *testing.T) {
	iam, addr := startFakeIAM(t)
	client := iamClient(t, "strict", addr)
	const principal = "serviceAccount:ci@p.iam.gserviceaccount.com"
	ctx := metadata.AppendToOutgoingContext(context.Background(), "x-emulator-principal", principal)

	const (
		loc  = "projects/p/locations/global"
		ring = loc + "/keyRings/r"
		sym  = ring + "/cryptoKeys/sym"
		sign = ring + "/cryptoKeys/sign"
		dec  = ring + "/cryptoKeys/dec"
		mac  = ring + "/cryptoKeys/mac"
		raw  = ring + "/cryptoKeys/raw"
		kem  = ring + "/cryptoKeys/kem"
		job  = ring + "/importJobs/job"
	)
	v := func(key string, n string) string { return key + "/cryptoKeyVersions/" + n }
	newKey := func(id string, purpose kmspb.CryptoKey_CryptoKeyPurpose, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) func() error {
		return func() error {
			_, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{Parent: ring, CryptoKeyId: id, CryptoKey: &kmspb.CryptoKey{
				Purpose: purpose, VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: alg},
			}})
			return err
		}
	}
	var ciphertext []byte

	steps := []struct {
		name string
		call func() error
		want []permissionCheck
	}{
		{"CreateKeyRing", func() error {
			_, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{Parent: loc, KeyRingId: "r"})
			return err
		}, []permissionCheck{{"cloudkms.keyRings.create", loc, principal}}},
		{"GetKeyRing", func() error { _, err := client.GetKeyRing(ctx, &kmspb.GetKeyRingRequest{Name: ring}); return err },
			[]permissionCheck{{"cloudkms.keyRings.get", ring, principal}}},
		{"ListKeyRings", func() error { _, err := client.ListKeyRings(ctx, &kmspb.ListKeyRingsRequest{Parent: loc}); return err },
			[]permissionCheck{{"cloudkms.keyRings.list", loc, principal}}},
		{"CreateCryptoKey", newKey("sym", kmspb.CryptoKey_ENCRYPT_DECRYPT, kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION),
			[]permissionCheck{{"cloudkms.cryptoKeys.create", ring, principal}}},
		{"GetCryptoKey", func() error { _, err := client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{Name: sym}); return err },
			[]permissionCheck{{"cloudkms.cryptoKeys.get", sym, principal}}},
		{"ListCryptoKeys", func() error {
			_, err := client.ListCryptoKeys(ctx, &kmspb.ListCryptoKeysRequest{Parent: ring})
			return err
		},
			[]permissionCheck{{"cloudkms.cryptoKeys.list", ring, principal}}},
		{"UpdateCryptoKey", func() error {
			_, err := client.UpdateCryptoKey(ctx, &kmspb.UpdateCryptoKeyRequest{
				CryptoKey:  &kmspb.CryptoKey{Name: sym, Labels: map[string]string{"a": "b"}},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
			})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeys.update", sym, principal}}},
		{"Encrypt", func() error {
			resp, err := client.Encrypt(ctx, &kmspb.EncryptRequest{Name: sym, Plaintext: []byte("x")})
			if err == nil {
				ciphertext = resp.Ciphertext
			}
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToEncrypt", sym, principal}}},
		{"Decrypt", func() error {
			_, err := client.Decrypt(ctx, &kmspb.DecryptRequest{Name: sym, Ciphertext: ciphertext})
			return err
		},
			[]permissionCheck{{"cloudkms.cryptoKeyVersions.useToDecrypt", sym, principal}}},
		{"CreateCryptoKeyVersion", func() error {
			_, err := client.CreateCryptoKeyVersion(ctx, &kmspb.CreateCryptoKeyVersionRequest{Parent: sym, CryptoKeyVersion: &kmspb.CryptoKeyVersion{}})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.create", sym, principal}}},
		{"GetCryptoKeyVersion", func() error {
			_, err := client.GetCryptoKeyVersion(ctx, &kmspb.GetCryptoKeyVersionRequest{Name: v(sym, "2")})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.get", v(sym, "2"), principal}}},
		{"ListCryptoKeyVersions", func() error {
			_, err := client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: sym})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.list", sym, principal}}},
		{"UpdateCryptoKeyVersion", func() error {
			_, err := client.UpdateCryptoKeyVersion(ctx, &kmspb.UpdateCryptoKeyVersionRequest{
				CryptoKeyVersion: &kmspb.CryptoKeyVersion{Name: v(sym, "2"), State: kmspb.CryptoKeyVersion_DISABLED},
				UpdateMask:       &fieldmaskpb.FieldMask{Paths: []string{"state"}},
			})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.update", v(sym, "2"), principal}}},
		{"UpdateCryptoKeyPrimaryVersion", func() error {
			_, err := client.UpdateCryptoKeyPrimaryVersion(ctx, &kmspb.UpdateCryptoKeyPrimaryVersionRequest{Name: sym, CryptoKeyVersionId: "1"})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeys.update", sym, principal}}},
		{"DestroyCryptoKeyVersion", func() error {
			_, err := client.DestroyCryptoKeyVersion(ctx, &kmspb.DestroyCryptoKeyVersionRequest{Name: v(sym, "2")})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.destroy", v(sym, "2"), principal}}},
		{"RestoreCryptoKeyVersion", func() error {
			_, err := client.RestoreCryptoKeyVersion(ctx, &kmspb.RestoreCryptoKeyVersionRequest{Name: v(sym, "2")})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.restore", v(sym, "2"), principal}}},
		{"create signing key", newKey("sign", kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256), nil},
		{"GetPublicKey", func() error {
			_, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: v(sign, "1")})
			return err
		},
			[]permissionCheck{{"cloudkms.cryptoKeyVersions.viewPublicKey", v(sign, "1"), principal}}},
		{"AsymmetricSign", func() error {
			_, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: v(sign, "1"), Data: []byte("x")})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToSign", v(sign, "1"), principal}}},
		{"create decryption key", newKey("dec", kmspb.CryptoKey_ASYMMETRIC_DECRYPT, kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256), nil},
		{"AsymmetricDecrypt", func() error {
			_, err := client.AsymmetricDecrypt(ctx, &kmspb.AsymmetricDecryptRequest{Name: v(dec, "1"), Ciphertext: []byte("not a ciphertext")})
			return ignoreNonIAM(err)
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToDecrypt", v(dec, "1"), principal}}},
		{"create MAC key", newKey("mac", kmspb.CryptoKey_MAC, kmspb.CryptoKeyVersion_HMAC_SHA256), nil},
		{"MacSign", func() error {
			_, err := client.MacSign(ctx, &kmspb.MacSignRequest{Name: v(mac, "1"), Data: []byte("x")})
			return err
		},
			[]permissionCheck{{"cloudkms.cryptoKeyVersions.useToSign", v(mac, "1"), principal}}},
		{"MacVerify", func() error {
			_, err := client.MacVerify(ctx, &kmspb.MacVerifyRequest{Name: v(mac, "1"), Data: []byte("x"), Mac: make([]byte, 32)})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToVerify", v(mac, "1"), principal}}},
		{"create raw key", newKey("raw", kmspb.CryptoKey_RAW_ENCRYPT_DECRYPT, kmspb.CryptoKeyVersion_AES_256_GCM), nil},
		{"RawEncrypt", func() error {
			_, err := client.RawEncrypt(ctx, &kmspb.RawEncryptRequest{Name: v(raw, "1"), Plaintext: []byte("x")})
			return err
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToEncrypt", v(raw, "1"), principal}}},
		{"RawDecrypt", func() error {
			_, err := client.RawDecrypt(ctx, &kmspb.RawDecryptRequest{Name: v(raw, "1"), Ciphertext: make([]byte, 32), InitializationVector: make([]byte, 12)})
			return ignoreNonIAM(err)
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToDecrypt", v(raw, "1"), principal}}},
		{"create KEM key", newKey("kem", kmspb.CryptoKey_KEY_ENCAPSULATION, kmspb.CryptoKeyVersion_ML_KEM_768), nil},
		{"Decapsulate", func() error {
			_, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: v(kem, "1"), Ciphertext: []byte("short")})
			return ignoreNonIAM(err)
		}, []permissionCheck{{"cloudkms.cryptoKeyVersions.useToDecapsulate", v(kem, "1"), principal}}},
		{"GenerateRandomBytes", func() error {
			_, err := client.GenerateRandomBytes(ctx, &kmspb.GenerateRandomBytesRequest{Location: loc, LengthBytes: 8, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE})
			return err
		}, []permissionCheck{{"cloudkms.locations.generateRandomBytes", loc, principal}}},
		{"CreateImportJob", func() error {
			_, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{Parent: ring, ImportJobId: "job", ImportJob: &kmspb.ImportJob{
				ImportMethod: kmspb.ImportJob_RSA_OAEP_3072_SHA256, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
			}})
			return err
		}, []permissionCheck{{"cloudkms.importJobs.create", ring, principal}}},
		{"GetImportJob", func() error { _, err := client.GetImportJob(ctx, &kmspb.GetImportJobRequest{Name: job}); return err },
			[]permissionCheck{{"cloudkms.importJobs.get", job, principal}}},
		{"ListImportJobs", func() error {
			_, err := client.ListImportJobs(ctx, &kmspb.ListImportJobsRequest{Parent: ring})
			return err
		},
			[]permissionCheck{{"cloudkms.importJobs.list", ring, principal}}},
		{"ImportCryptoKeyVersion", func() error {
			_, err := client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
				Parent: sym, Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION, ImportJob: job, WrappedKey: []byte("not wrapped"),
			})
			return ignoreNonIAM(err)
		}, []permissionCheck{
			{"cloudkms.cryptoKeyVersions.create", sym, principal},
			{"cloudkms.importJobs.useToImport", job, principal},
		}},
	}

	for _, step := range steps {
		if err := step.call(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		got := iam.take()
		if step.want == nil {
			continue
		}
		if len(got) != len(step.want) {
			t.Errorf("%s: checked %v, want %v", step.name, got, step.want)
			continue
		}
		for i := range got {
			if got[i] != step.want[i] {
				t.Errorf("%s: check %d = %+v, want %+v", step.name, i, got[i], step.want[i])
			}
		}
	}
}

// ignoreNonIAM drops errors that come after the permission check (an invalid
// ciphertext, say), so a step fails only for an IAM error.
func ignoreNonIAM(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unavailable, codes.Internal:
		return err
	}
	return nil
}

func TestIAM_Decisions(t *testing.T) {
	t.Run("denied permission", func(t *testing.T) {
		iam, addr := startFakeIAM(t)
		iam.deny["cloudkms.keyRings.create"] = true
		client := iamClient(t, "strict", addr)
		_, err := client.CreateKeyRing(context.Background(), &kmspb.CreateKeyRingRequest{Parent: "projects/p/locations/global", KeyRingId: "r"})
		requireCode(t, err, codes.PermissionDenied)
	})

	// An address nothing listens on: grab a free port, then close it.
	unreachable := func(t *testing.T) string {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := lis.Addr().String()
		lis.Close()
		return addr
	}

	t.Run("strict and IAM unreachable", func(t *testing.T) {
		client := iamClient(t, "strict", unreachable(t))
		_, err := client.CreateKeyRing(context.Background(), &kmspb.CreateKeyRingRequest{Parent: "projects/p/locations/global", KeyRingId: "r"})
		requireCode(t, err, codes.Unavailable)
	})

	t.Run("permissive and IAM unreachable", func(t *testing.T) {
		client := iamClient(t, "permissive", unreachable(t))
		if _, err := client.CreateKeyRing(context.Background(), &kmspb.CreateKeyRingRequest{Parent: "projects/p/locations/global", KeyRingId: "r"}); err != nil {
			t.Fatalf("permissive mode should fail open: %v", err)
		}
	})

	t.Run("trace logs decisions", func(t *testing.T) {
		iam, addr := startFakeIAM(t)
		iam.deny["cloudkms.keyRings.get"] = true
		t.Setenv("IAM_TRACE", "true")
		var buf bytes.Buffer
		prev := log.Writer()
		log.SetOutput(&buf)
		t.Cleanup(func() { log.SetOutput(prev) })

		client := iamClient(t, "strict", addr)
		ctx := context.Background()
		if _, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{Parent: "projects/p/locations/global", KeyRingId: "r"}); err != nil {
			t.Fatalf("CreateKeyRing: %v", err)
		}
		_, _ = client.GetKeyRing(ctx, &kmspb.GetKeyRingRequest{Name: "projects/p/locations/global/keyRings/r"})
		out := buf.String()
		for _, want := range []string{
			"IAM decision=ALLOW operation=CreateKeyRing permission=cloudkms.keyRings.create resource=projects/p/locations/global principal=(none)",
			"IAM decision=DENY operation=GetKeyRing permission=cloudkms.keyRings.get",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("trace output missing %q:\n%s", want, out)
			}
		}
	})
}
