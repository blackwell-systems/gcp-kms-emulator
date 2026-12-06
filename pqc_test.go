package gcp_kms_emulator_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"hash/crc32"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	gcp_kms_emulator "github.com/blackwell-systems/gcp-kms-emulator"
	"github.com/blackwell-systems/gcp-kms-emulator/internal/server"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// pqcSetup starts an emulator with one key ring and returns a client and the
// key ring name.
func pqcSetup(t *testing.T, ringID string) (kmspb.KeyManagementServiceClient, string) {
	t.Helper()
	_, lis, cleanup := setupTestServer(t)
	t.Cleanup(cleanup)
	conn, connCleanup := setupTestClient(t, lis)
	t.Cleanup(connCleanup)
	client := kmspb.NewKeyManagementServiceClient(conn)

	kr, err := client.CreateKeyRing(context.Background(), &kmspb.CreateKeyRingRequest{
		Parent:    "projects/test/locations/us-central1",
		KeyRingId: ringID,
	})
	if err != nil {
		t.Fatalf("CreateKeyRing: %v", err)
	}
	return client, kr.Name
}

func createPQCKey(t *testing.T, client kmspb.KeyManagementServiceClient, ring string, purpose kmspb.CryptoKey_CryptoKeyPurpose, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) *kmspb.CryptoKey {
	t.Helper()
	key, err := client.CreateCryptoKey(context.Background(), &kmspb.CreateCryptoKeyRequest{
		Parent:      ring,
		CryptoKeyId: strings.ToLower(strings.ReplaceAll(alg.String(), "_", "-")),
		CryptoKey: &kmspb.CryptoKey{
			Purpose:         purpose,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: alg},
		},
	})
	if err != nil {
		t.Fatalf("CreateCryptoKey %s: %v", alg, err)
	}
	return key
}

// nistPQCPublicKey fetches a version's public key in NIST_PQC format and
// checks the response envelope.
func nistPQCPublicKey(t *testing.T, client kmspb.KeyManagementServiceClient, version string, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) []byte {
	t.Helper()
	resp, err := client.GetPublicKey(context.Background(), &kmspb.GetPublicKeyRequest{
		Name:            version,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
	if err != nil {
		t.Fatalf("GetPublicKey NIST_PQC: %v", err)
	}
	if resp.Algorithm != alg {
		t.Fatalf("algorithm = %v, want %v", resp.Algorithm, alg)
	}
	if resp.PublicKeyFormat != kmspb.PublicKey_NIST_PQC {
		t.Fatalf("public_key_format = %v, want NIST_PQC", resp.PublicKeyFormat)
	}
	if resp.Pem != "" || resp.PemCrc32C != nil {
		t.Fatalf("pem fields set for an explicit format: %q", resp.Pem)
	}
	if resp.Name != version || resp.ProtectionLevel != kmspb.ProtectionLevel_SOFTWARE {
		t.Fatalf("name/protection = %q/%v", resp.Name, resp.ProtectionLevel)
	}
	data := resp.GetPublicKey().GetData()
	if want := int64(crc32.Checksum(data, castagnoli)); resp.GetPublicKey().GetCrc32CChecksum().GetValue() != want {
		t.Fatalf("public_key crc32c = %d, want %d", resp.GetPublicKey().GetCrc32CChecksum().GetValue(), want)
	}
	return data
}

// encapsulate runs ML-KEM encapsulation client-side, as Cloud KMS callers do.
func encapsulate(t *testing.T, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, pub []byte) (secret, ciphertext []byte) {
	t.Helper()
	switch alg {
	case kmspb.CryptoKeyVersion_ML_KEM_768:
		ek, err := mlkem.NewEncapsulationKey768(pub)
		if err != nil {
			t.Fatalf("NewEncapsulationKey768: %v", err)
		}
		secret, ciphertext = ek.Encapsulate()
	case kmspb.CryptoKeyVersion_ML_KEM_1024:
		ek, err := mlkem.NewEncapsulationKey1024(pub)
		if err != nil {
			t.Fatalf("NewEncapsulationKey1024: %v", err)
		}
		secret, ciphertext = ek.Encapsulate()
	default:
		t.Fatalf("not an ML-KEM algorithm: %v", alg)
	}
	return secret, ciphertext
}

func mldsaParams(t *testing.T, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) mldsa.Parameters {
	t.Helper()
	switch alg {
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU:
		return mldsa.MLDSA44()
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU:
		return mldsa.MLDSA65()
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return mldsa.MLDSA87()
	}
	t.Fatalf("not an ML-DSA algorithm: %v", alg)
	return mldsa.Parameters{}
}

// externalMu computes the FIPS 204 message representative for message under
// public key pk with an empty context: SHAKE256(SHAKE256(pk, 64) || 0 || 0 || M, 64).
func externalMu(pk, message []byte) []byte {
	tr := sha3.SumSHAKE256(pk, 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, 0})
	h.Write(message)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu
}

func TestIntegration_MLKEM_EncapsulateDecapsulate(t *testing.T) {
	client, ring := pqcSetup(t, "mlkem-ring")
	ctx := context.Background()

	for _, alg := range []kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		kmspb.CryptoKeyVersion_ML_KEM_768,
		kmspb.CryptoKeyVersion_ML_KEM_1024,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			key := createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, alg)
			version := key.Primary.Name
			if key.Primary.Algorithm != alg {
				t.Fatalf("primary algorithm = %v, want %v", key.Primary.Algorithm, alg)
			}

			secret, ciphertext := encapsulate(t, alg, nistPQCPublicKey(t, client, version, alg))

			ctCRC := int64(crc32.Checksum(ciphertext, castagnoli))
			resp, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{
				Name:             version,
				Ciphertext:       ciphertext,
				CiphertextCrc32C: wrapperspb.Int64(ctCRC),
			})
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(resp.SharedSecret, secret) {
				t.Fatal("decapsulated secret differs from the encapsulated one")
			}
			if resp.Name != version || resp.ProtectionLevel != kmspb.ProtectionLevel_SOFTWARE {
				t.Fatalf("name/protection = %q/%v", resp.Name, resp.ProtectionLevel)
			}
			if !resp.VerifiedCiphertextCrc32C {
				t.Error("verified_ciphertext_crc32c = false, want true")
			}
			if want := int64(crc32.Checksum(secret, castagnoli)); resp.GetSharedSecretCrc32C() != want {
				t.Errorf("shared_secret_crc32c = %d, want %d", resp.GetSharedSecretCrc32C(), want)
			}

			// ML-KEM implicit rejection: a tampered ciphertext of the right
			// size yields a different secret, not an error.
			tampered := bytes.Clone(ciphertext)
			tampered[0] ^= 0xff
			resp, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version, Ciphertext: tampered})
			if err != nil {
				t.Fatalf("Decapsulate tampered: %v", err)
			}
			if bytes.Equal(resp.SharedSecret, secret) {
				t.Fatal("tampered ciphertext decapsulated to the original secret")
			}
			if resp.VerifiedCiphertextCrc32C {
				t.Error("verified_ciphertext_crc32c = true without a request checksum")
			}

			_, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version, Ciphertext: ciphertext[1:]})
			requireCode(t, err, codes.InvalidArgument)
			_, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version})
			requireCode(t, err, codes.InvalidArgument)
			_, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{
				Name: version, Ciphertext: ciphertext, CiphertextCrc32C: wrapperspb.Int64(ctCRC + 1),
			})
			requireCode(t, err, codes.InvalidArgument)
		})
	}
}

func TestIntegration_MLKEM_PublicKeyFormats(t *testing.T) {
	client, ring := pqcSetup(t, "mlkem-format-ring")
	key := createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, kmspb.CryptoKeyVersion_ML_KEM_768)

	pub := nistPQCPublicKey(t, client, key.Primary.Name, kmspb.CryptoKeyVersion_ML_KEM_768)
	if len(pub) != mlkem.EncapsulationKeySize768 {
		t.Fatalf("public key is %d bytes, want %d", len(pub), mlkem.EncapsulationKeySize768)
	}

	for _, format := range []kmspb.PublicKey_PublicKeyFormat{
		kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED,
		kmspb.PublicKey_PEM,
		kmspb.PublicKey_DER,
		kmspb.PublicKey_XWING_RAW_BYTES,
	} {
		t.Run(format.String(), func(t *testing.T) {
			_, err := client.GetPublicKey(context.Background(), &kmspb.GetPublicKeyRequest{Name: key.Primary.Name, PublicKeyFormat: format})
			requireCode(t, err, codes.InvalidArgument)
		})
	}
}

func TestIntegration_MLKEM_VersionLifecycle(t *testing.T) {
	client, ring := pqcSetup(t, "mlkem-life-ring")
	ctx := context.Background()
	alg := kmspb.CryptoKeyVersion_ML_KEM_1024
	key := createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, alg)

	v2, err := client.CreateCryptoKeyVersion(ctx, &kmspb.CreateCryptoKeyVersionRequest{
		Parent:           key.Name,
		CryptoKeyVersion: &kmspb.CryptoKeyVersion{},
	})
	if err != nil {
		t.Fatalf("CreateCryptoKeyVersion: %v", err)
	}
	if v2.Algorithm != alg {
		t.Fatalf("v2 algorithm = %v, want %v", v2.Algorithm, alg)
	}
	pub1 := nistPQCPublicKey(t, client, key.Primary.Name, alg)
	pub2 := nistPQCPublicKey(t, client, v2.Name, alg)
	if bytes.Equal(pub1, pub2) {
		t.Fatal("two versions share the same public key")
	}

	// A ciphertext for v1 does not decapsulate to the same secret under v2.
	secret, ciphertext := encapsulate(t, alg, pub1)
	resp, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: v2.Name, Ciphertext: ciphertext})
	if err != nil {
		t.Fatalf("Decapsulate v2: %v", err)
	}
	if bytes.Equal(resp.SharedSecret, secret) {
		t.Fatal("v2 recovered a secret encapsulated to v1")
	}

	if _, err := client.UpdateCryptoKeyVersion(ctx, &kmspb.UpdateCryptoKeyVersionRequest{
		CryptoKeyVersion: &kmspb.CryptoKeyVersion{Name: key.Primary.Name, State: kmspb.CryptoKeyVersion_DISABLED},
		UpdateMask:       &fieldmaskpb.FieldMask{Paths: []string{"state"}},
	}); err != nil {
		t.Fatalf("disable v1: %v", err)
	}
	_, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: key.Primary.Name, Ciphertext: ciphertext})
	requireCode(t, err, codes.FailedPrecondition)
	// Disabled versions still serve their public key.
	nistPQCPublicKey(t, client, key.Primary.Name, alg)
}

func TestIntegration_MLDSA_SignVerify(t *testing.T) {
	client, ring := pqcSetup(t, "mldsa-ring")
	ctx := context.Background()

	for _, alg := range []kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			params := mldsaParams(t, alg)
			key := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, alg)
			version := key.Primary.Name

			raw := nistPQCPublicKey(t, client, version, alg)
			pk, err := mldsa.NewPublicKey(params, raw)
			if err != nil {
				t.Fatalf("NewPublicKey: %v", err)
			}

			// PEM and DER are also offered for ML-DSA, as SPKI (RFC 9881).
			pemResp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: kmspb.PublicKey_PEM})
			if err != nil {
				t.Fatalf("GetPublicKey PEM: %v", err)
			}
			block, _ := pem.Decode(pemResp.GetPublicKey().GetData())
			if block == nil || block.Type != "PUBLIC KEY" {
				t.Fatalf("PEM public key does not decode: %q", pemResp.GetPublicKey().GetData())
			}
			derResp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: kmspb.PublicKey_DER})
			if err != nil {
				t.Fatalf("GetPublicKey DER: %v", err)
			}
			if !bytes.Equal(derResp.GetPublicKey().GetData(), block.Bytes) {
				t.Fatal("DER public key differs from the PEM body")
			}
			parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Fatalf("ParsePKIXPublicKey: %v", err)
			}
			if !pk.Equal(parsed) {
				t.Fatal("SPKI public key differs from the NIST_PQC public key")
			}

			_, err = client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version})
			requireCode(t, err, codes.InvalidArgument)

			data := []byte("pure ML-DSA signs the message itself")
			resp, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
				Name: version, Data: data, DataCrc32C: wrapperspb.Int64(int64(crc32.Checksum(data, castagnoli))),
			})
			if err != nil {
				t.Fatalf("AsymmetricSign: %v", err)
			}
			if len(resp.Signature) != params.SignatureSize() {
				t.Fatalf("signature is %d bytes, want %d", len(resp.Signature), params.SignatureSize())
			}
			if err := mldsa.Verify(pk, data, resp.Signature, nil); err != nil {
				t.Fatalf("signature does not verify: %v", err)
			}
			if !resp.VerifiedDataCrc32C {
				t.Error("verified_data_crc32c = false, want true")
			}

			sum := sha256.Sum256(data)
			for name, digest := range map[string]*kmspb.Digest{
				"sha256":      {Digest: &kmspb.Digest_Sha256{Sha256: sum[:]}},
				"external_mu": {Digest: &kmspb.Digest_ExternalMu{ExternalMu: externalMu(raw, data)}},
			} {
				_, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: version, Digest: digest})
				if err == nil {
					t.Fatalf("digest %s: sign succeeded, want InvalidArgument", name)
				}
				requireCode(t, err, codes.InvalidArgument)
			}
		})
	}
}

func TestIntegration_MLDSA_ExternalMu(t *testing.T) {
	client, ring := pqcSetup(t, "mldsa-mu-ring")
	ctx := context.Background()

	for _, alg := range []kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			key := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, alg)
			version := key.Primary.Name
			raw := nistPQCPublicKey(t, client, version, alg)
			pk, err := mldsa.NewPublicKey(mldsaParams(t, alg), raw)
			if err != nil {
				t.Fatalf("NewPublicKey: %v", err)
			}

			message := []byte("hashed by the caller, signed by KMS")
			mu := externalMu(raw, message)
			resp, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
				Name:         version,
				Digest:       &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}},
				DigestCrc32C: wrapperspb.Int64(int64(crc32.Checksum(mu, castagnoli))),
			})
			if err != nil {
				t.Fatalf("AsymmetricSign: %v", err)
			}
			// The signature over mu is an ordinary ML-DSA signature of the message.
			if err := mldsa.Verify(pk, message, resp.Signature, nil); err != nil {
				t.Fatalf("signature does not verify over the message: %v", err)
			}
			if !resp.VerifiedDigestCrc32C {
				t.Error("verified_digest_crc32c = false, want true")
			}

			sum := sha256.Sum256(message)
			for name, req := range map[string]*kmspb.AsymmetricSignRequest{
				"data":        {Name: version, Data: message},
				"sha256":      {Name: version, Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: sum[:]}}},
				"short mu":    {Name: version, Digest: &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu[:32]}}},
				"data and mu": {Name: version, Data: message, Digest: &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}}},
			} {
				_, err := client.AsymmetricSign(ctx, req)
				if err == nil {
					t.Fatalf("%s: sign succeeded, want InvalidArgument", name)
				}
				requireCode(t, err, codes.InvalidArgument)
			}
		})
	}
}

func TestIntegration_PQC_PurposeAndAlgorithmMismatch(t *testing.T) {
	client, ring := pqcSetup(t, "pqc-mismatch-ring")
	ctx := context.Background()

	create := func(id string, purpose kmspb.CryptoKey_CryptoKeyPurpose, tmpl *kmspb.CryptoKeyVersionTemplate) error {
		_, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
			Parent:      ring,
			CryptoKeyId: id,
			CryptoKey:   &kmspb.CryptoKey{Purpose: purpose, VersionTemplate: tmpl},
		})
		return err
	}
	for _, tc := range []struct {
		id      string
		purpose kmspb.CryptoKey_CryptoKeyPurpose
		tmpl    *kmspb.CryptoKeyVersionTemplate
	}{
		{"kem-no-algorithm", kmspb.CryptoKey_KEY_ENCAPSULATION, nil},
		{"kem-rsa", kmspb.CryptoKey_KEY_ENCAPSULATION, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256}},
		{"sign-mlkem", kmspb.CryptoKey_ASYMMETRIC_SIGN, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_ML_KEM_768}},
		{"decrypt-mldsa", kmspb.CryptoKey_ASYMMETRIC_DECRYPT, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			requireCode(t, create(tc.id, tc.purpose, tc.tmpl), codes.InvalidArgument)
		})
	}

	// The pre-hash SLH-DSA variant is valid in Cloud KMS but not implemented:
	// it is reported as unsupported, not as a purpose mismatch.
	err := create("hash-slh-dsa", kmspb.CryptoKey_ASYMMETRIC_SIGN, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256})
	if err == nil || status.Code(err) == codes.InvalidArgument || !strings.Contains(err.Error(), "unsupported algorithm") {
		t.Fatalf("PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256: err = %v, want an unsupported-algorithm error", err)
	}
	// X-Wing and SLH-DSA need the matching purpose.
	requireCode(t, create("sign-xwing", kmspb.CryptoKey_ASYMMETRIC_SIGN, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_KEM_XWING}), codes.InvalidArgument)
	requireCode(t, create("kem-slh-dsa", kmspb.CryptoKey_KEY_ENCAPSULATION, &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S}), codes.InvalidArgument)

	kemKey := createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, kmspb.CryptoKeyVersion_ML_KEM_768)
	_, err = client.CreateCryptoKeyVersion(ctx, &kmspb.CreateCryptoKeyVersionRequest{
		Parent:           kemKey.Name,
		CryptoKeyVersion: &kmspb.CryptoKeyVersion{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44},
	})
	requireCode(t, err, codes.InvalidArgument)

	// Operations a KEM or ML-DSA key's purpose does not allow.
	signKey := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44)
	_, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: signKey.Primary.Name, Ciphertext: make([]byte, mlkem.CiphertextSize768)})
	requireCode(t, err, codes.FailedPrecondition)
	_, err = client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: kemKey.Primary.Name, Data: []byte("x")})
	requireCode(t, err, codes.FailedPrecondition)

	// external_mu is only for ML-DSA external-mu keys.
	ecKey := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)
	_, err = client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:   ecKey.Primary.Name,
		Digest: &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: make([]byte, 64)}},
	})
	requireCode(t, err, codes.InvalidArgument)
}

// TestIntegration_ClassicalPublicKeyFormats covers explicit PEM and DER
// requests for non-PQC keys, which return the key in the public_key field.
func TestIntegration_ClassicalPublicKeyFormats(t *testing.T) {
	client, ring := pqcSetup(t, "classical-format-ring")
	ctx := context.Background()
	key := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)
	version := key.Primary.Name

	legacy, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version})
	if err != nil {
		t.Fatalf("GetPublicKey: %v", err)
	}
	if legacy.Pem == "" || legacy.PublicKey != nil {
		t.Fatalf("unset format: pem %q, public_key %v; want pem only", legacy.Pem, legacy.PublicKey)
	}

	pemResp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: kmspb.PublicKey_PEM})
	if err != nil {
		t.Fatalf("GetPublicKey PEM: %v", err)
	}
	if string(pemResp.GetPublicKey().GetData()) != legacy.Pem || pemResp.Pem != "" {
		t.Fatalf("PEM format: public_key %q, pem %q", pemResp.GetPublicKey().GetData(), pemResp.Pem)
	}
	if pemResp.PublicKeyFormat != kmspb.PublicKey_PEM {
		t.Fatalf("public_key_format = %v, want PEM", pemResp.PublicKeyFormat)
	}

	derResp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: kmspb.PublicKey_DER})
	if err != nil {
		t.Fatalf("GetPublicKey DER: %v", err)
	}
	if _, err := x509.ParsePKIXPublicKey(derResp.GetPublicKey().GetData()); err != nil {
		t.Fatalf("DER public key does not parse: %v", err)
	}

	for _, format := range []kmspb.PublicKey_PublicKeyFormat{kmspb.PublicKey_NIST_PQC, kmspb.PublicKey_XWING_RAW_BYTES} {
		_, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: format})
		requireCode(t, err, codes.InvalidArgument)
	}
}

func TestIntegration_PQC_PersistenceAcrossRestart(t *testing.T) {
	t.Setenv(server.DataDirEnv, t.TempDir())
	ctx := context.Background()
	const ring = "projects/test/locations/global/keyRings/pqc-persisted"
	kemAlg := kmspb.CryptoKeyVersion_ML_KEM_768
	dsaAlg := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65
	kemVersion := ring + "/cryptoKeys/ml-kem-768/cryptoKeyVersions/1"
	dsaVersion := ring + "/cryptoKeys/pq-sign-ml-dsa-65/cryptoKeyVersions/1"

	var secret, ciphertext, dsaPub []byte
	if !t.Run("first run", func(t *testing.T) {
		_, lis, cleanup := setupTestServer(t)
		defer cleanup()
		conn, connCleanup := setupTestClient(t, lis)
		defer connCleanup()
		client := kmspb.NewKeyManagementServiceClient(conn)
		if _, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{Parent: "projects/test/locations/global", KeyRingId: "pqc-persisted"}); err != nil {
			t.Fatalf("CreateKeyRing: %v", err)
		}
		createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, kemAlg)
		createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, dsaAlg)
		secret, ciphertext = encapsulate(t, kemAlg, nistPQCPublicKey(t, client, kemVersion, kemAlg))
		dsaPub = nistPQCPublicKey(t, client, dsaVersion, dsaAlg)
	}) {
		t.FailNow()
	}

	_, lis, cleanup := setupTestServer(t)
	defer cleanup()
	conn, connCleanup := setupTestClient(t, lis)
	defer connCleanup()
	client := kmspb.NewKeyManagementServiceClient(conn)

	resp, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: kemVersion, Ciphertext: ciphertext})
	if err != nil {
		t.Fatalf("Decapsulate after restart: %v", err)
	}
	if !bytes.Equal(resp.SharedSecret, secret) {
		t.Fatal("restored ML-KEM key recovered a different secret")
	}

	if got := nistPQCPublicKey(t, client, dsaVersion, dsaAlg); !bytes.Equal(got, dsaPub) {
		t.Fatal("restored ML-DSA key has a different public key")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), dsaPub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	data := []byte("signed after restart")
	sig, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: dsaVersion, Data: data})
	if err != nil {
		t.Fatalf("AsymmetricSign after restart: %v", err)
	}
	if err := mldsa.Verify(pk, data, sig.Signature, nil); err != nil {
		t.Fatalf("signature from restored key does not verify: %v", err)
	}
}

// TestREST_PQC drives ML-KEM decapsulation and ML-DSA external-mu signing
// through the REST gateway.
func TestREST_PQC(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcServer := grpc.NewServer()
	kmsServer, err := server.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	kmspb.RegisterKeyManagementServiceServer(grpcServer, kmsServer)
	go func() { _ = grpcServer.Serve(lis) }()
	defer grpcServer.Stop()

	handler, err := gcp_kms_emulator.NewGatewayHandler(lis.Addr().String())
	if err != nil {
		t.Fatalf("NewGatewayHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		out := map[string]any{}
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatalf("decode %s %s: %v (%s)", method, path, err, buf.String())
		}
		return resp.StatusCode, out
	}
	b64 := base64.StdEncoding.EncodeToString
	unb64 := func(v any) []byte {
		t.Helper()
		s, _ := v.(string)
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode base64 %v: %v", v, err)
		}
		return b
	}

	const ring = "/v1/projects/rest/locations/global/keyRings/pqc-ring"
	if code, out := do("POST", "/v1/projects/rest/locations/global/keyRings?keyRingId=pqc-ring", `{}`); code != 200 {
		t.Fatalf("CreateKeyRing: %d %v", code, out)
	}

	// ML-KEM-768: fetch the NIST PQC key, encapsulate, decapsulate.
	if code, out := do("POST", ring+"/cryptoKeys?cryptoKeyId=kem",
		`{"purpose":"KEY_ENCAPSULATION","versionTemplate":{"algorithm":"ML_KEM_768"}}`); code != 200 {
		t.Fatalf("CreateCryptoKey KEM: %d %v", code, out)
	}
	kemVersion := ring + "/cryptoKeys/kem/cryptoKeyVersions/1"
	code, out := do("GET", kemVersion+"/publicKey?publicKeyFormat=NIST_PQC", "")
	if code != 200 {
		t.Fatalf("GetPublicKey NIST_PQC: %d %v", code, out)
	}
	if out["publicKeyFormat"] != "NIST_PQC" || out["algorithm"] != "ML_KEM_768" {
		t.Fatalf("publicKeyFormat/algorithm = %v/%v", out["publicKeyFormat"], out["algorithm"])
	}
	pubField, _ := out["publicKey"].(map[string]any)
	secret, ciphertext := encapsulate(t, kmspb.CryptoKeyVersion_ML_KEM_768, unb64(pubField["data"]))

	code, out = do("POST", kemVersion+":decapsulate", `{"ciphertext":"`+b64(ciphertext)+`"}`)
	if code != 200 {
		t.Fatalf("decapsulate: %d %v", code, out)
	}
	if !bytes.Equal(unb64(out["sharedSecret"]), secret) {
		t.Fatal("REST decapsulate returned a different secret")
	}

	if code, out := do("GET", kemVersion+"/publicKey", ""); code != http.StatusBadRequest {
		t.Fatalf("GetPublicKey without format on ML-KEM: status %d %v, want 400", code, out)
	}

	// ML-DSA-65 external mu.
	if code, out := do("POST", ring+"/cryptoKeys?cryptoKeyId=mu",
		`{"purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"PQ_SIGN_ML_DSA_65_EXTERNAL_MU"}}`); code != 200 {
		t.Fatalf("CreateCryptoKey ML-DSA: %d %v", code, out)
	}
	muVersion := ring + "/cryptoKeys/mu/cryptoKeyVersions/1"
	code, out = do("GET", muVersion+"/publicKey?publicKeyFormat=NIST_PQC", "")
	if code != 200 {
		t.Fatalf("GetPublicKey ML-DSA: %d %v", code, out)
	}
	pubField, _ = out["publicKey"].(map[string]any)
	raw := unb64(pubField["data"])
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	message := []byte("rest external mu")
	code, out = do("POST", muVersion+":asymmetricSign", `{"digest":{"externalMu":"`+b64(externalMu(raw, message))+`"}}`)
	if code != 200 {
		t.Fatalf("asymmetricSign externalMu: %d %v", code, out)
	}
	if err := mldsa.Verify(pk, message, unb64(out["signature"]), nil); err != nil {
		t.Fatalf("REST external-mu signature does not verify: %v", err)
	}
}
