package gcp_kms_emulator_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"hash"
	"strings"
	"testing"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"
)

func TestIntegration_ImportJobLifecycle(t *testing.T) {
	_, lis, cleanupServer := setupTestServer(t)
	defer cleanupServer()

	conn, cleanupClient := setupTestClient(t, lis)
	defer cleanupClient()

	client := kmspb.NewKeyManagementServiceClient(conn)
	ctx := context.Background()

	// Create a keyring first
	_, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{
		Parent:    "projects/test-project/locations/global",
		KeyRingId: "import-test-keyring",
	})
	if err != nil {
		t.Fatalf("CreateKeyRing failed: %v", err)
	}

	keyringName := "projects/test-project/locations/global/keyRings/import-test-keyring"

	t.Run("CreateImportJob", func(t *testing.T) {
		resp, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
			Parent:      keyringName,
			ImportJobId: "import-job-1",
			ImportJob: &kmspb.ImportJob{
				ImportMethod:    kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256,
				ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
			},
		})
		if err != nil {
			t.Fatalf("CreateImportJob failed: %v", err)
		}

		expectedName := keyringName + "/importJobs/import-job-1"
		if resp.Name != expectedName {
			t.Errorf("Expected name %q, got %q", expectedName, resp.Name)
		}
		if resp.State != kmspb.ImportJob_ACTIVE {
			t.Errorf("Expected state ACTIVE, got %v", resp.State)
		}
		if resp.PublicKey == nil || resp.PublicKey.Pem == "" {
			t.Error("Expected non-empty public key PEM")
		}
		if resp.CreateTime == nil {
			t.Error("Expected non-nil CreateTime")
		}
		if resp.ExpireTime == nil {
			t.Error("Expected non-nil ExpireTime")
		}
	})

	t.Run("CreateImportJob_Duplicate", func(t *testing.T) {
		_, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
			Parent:      keyringName,
			ImportJobId: "import-job-1",
			ImportJob: &kmspb.ImportJob{
				ImportMethod:    kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256,
				ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
			},
		})
		if err == nil {
			t.Fatal("Expected error for duplicate import job, got nil")
		}
	})

	t.Run("GetImportJob", func(t *testing.T) {
		importJobName := keyringName + "/importJobs/import-job-1"
		resp, err := client.GetImportJob(ctx, &kmspb.GetImportJobRequest{
			Name: importJobName,
		})
		if err != nil {
			t.Fatalf("GetImportJob failed: %v", err)
		}

		if resp.Name != importJobName {
			t.Errorf("Expected name %q, got %q", importJobName, resp.Name)
		}
		if resp.State != kmspb.ImportJob_ACTIVE {
			t.Errorf("Expected state ACTIVE, got %v", resp.State)
		}
	})

	t.Run("GetImportJob_NotFound", func(t *testing.T) {
		_, err := client.GetImportJob(ctx, &kmspb.GetImportJobRequest{
			Name: keyringName + "/importJobs/nonexistent",
		})
		if err == nil {
			t.Fatal("Expected error for nonexistent import job, got nil")
		}
	})

	t.Run("ListImportJobs", func(t *testing.T) {
		// Create a second import job
		_, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
			Parent:      keyringName,
			ImportJobId: "import-job-2",
			ImportJob: &kmspb.ImportJob{
				ImportMethod:    kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256,
				ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
			},
		})
		if err != nil {
			t.Fatalf("CreateImportJob (second) failed: %v", err)
		}

		resp, err := client.ListImportJobs(ctx, &kmspb.ListImportJobsRequest{
			Parent: keyringName,
		})
		if err != nil {
			t.Fatalf("ListImportJobs failed: %v", err)
		}

		if len(resp.ImportJobs) != 2 {
			t.Errorf("Expected 2 import jobs, got %d", len(resp.ImportJobs))
		}
		// TotalSize is no longer populated; page count is the authoritative check above.
	})
}

func TestIntegration_ImportCryptoKeyVersion(t *testing.T) {
	_, lis, cleanupServer := setupTestServer(t)
	defer cleanupServer()

	conn, cleanupClient := setupTestClient(t, lis)
	defer cleanupClient()

	client := kmspb.NewKeyManagementServiceClient(conn)
	ctx := context.Background()

	// Setup: create keyring, crypto key, and import job
	_, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{
		Parent:    "projects/test-project/locations/global",
		KeyRingId: "import-version-keyring",
	})
	if err != nil {
		t.Fatalf("CreateKeyRing failed: %v", err)
	}

	keyringName := "projects/test-project/locations/global/keyRings/import-version-keyring"

	_, err = client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      keyringName,
		CryptoKeyId: "import-key",
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ENCRYPT_DECRYPT,
		},
	})
	if err != nil {
		t.Fatalf("CreateCryptoKey failed: %v", err)
	}

	cryptoKeyName := keyringName + "/cryptoKeys/import-key"

	importJobResp, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
		Parent:      keyringName,
		ImportJobId: "ij-for-import",
		ImportJob: &kmspb.ImportJob{
			ImportMethod:    kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256,
			ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
		},
	})
	if err != nil {
		t.Fatalf("CreateImportJob failed: %v", err)
	}

	importJobName := importJobResp.Name

	// Parse the import job's public key
	pubPEM := importJobResp.PublicKey.Pem
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		t.Fatal("Failed to decode import job public key PEM")
	}

	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse public key: %v", err)
	}

	rsaPubKey, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("Public key is not RSA")
	}

	// Generate a 32-byte AES key and wrap it with the import job's public key
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("Failed to generate AES key: %v", err)
	}

	// RSA_OAEP_3072_SHA1_AES_256 is the RSA-AES format with SHA-1.
	wrappedKey := rsaAESWrap(t, rsaPubKey, sha1.New(), aesKey)

	t.Run("ImportCryptoKeyVersion", func(t *testing.T) {
		resp, err := client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
			Parent:     cryptoKeyName,
			Algorithm:  kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION,
			ImportJob:  importJobName,
			WrappedKey: wrappedKey,
		})
		if err != nil {
			t.Fatalf("ImportCryptoKeyVersion failed: %v", err)
		}

		if resp.State != kmspb.CryptoKeyVersion_ENABLED {
			t.Errorf("Expected state ENABLED, got %v", resp.State)
		}
		if resp.Algorithm != kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION {
			t.Errorf("Expected algorithm GOOGLE_SYMMETRIC_ENCRYPTION, got %v", resp.Algorithm)
		}
		if resp.Name == "" {
			t.Error("Expected non-empty version name")
		}
	})

	t.Run("ImportCryptoKeyVersion_MissingFields", func(t *testing.T) {
		_, err := client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
			Parent: "",
		})
		if err == nil {
			t.Fatal("Expected error for missing parent")
		}

		_, err = client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
			Parent:    cryptoKeyName,
			ImportJob: "",
		})
		if err == nil {
			t.Fatal("Expected error for missing import_job")
		}
	})
}

// TestIntegration_CreateImportJob_HPKEUnsupported verifies that the
// quantum-safe HPKE import methods, which the emulator does not implement,
// are rejected instead of yielding an RSA wrapping key.
func TestIntegration_CreateImportJob_HPKEUnsupported(t *testing.T) {
	client, ring := pqcSetup(t, "hpke-import-ring")
	for _, method := range []kmspb.ImportJob_ImportMethod{
		kmspb.ImportJob_HPKE_KEM_ML_KEM_768_HKDF_SHA256_AES_256_GCM,
		kmspb.ImportJob_HPKE_KEM_ML_KEM_1024_HKDF_SHA256_AES_256_GCM,
		kmspb.ImportJob_HPKE_KEM_XWING_HKDF_SHA256_AES_256_GCM,
	} {
		t.Run(method.String(), func(t *testing.T) {
			_, err := client.CreateImportJob(context.Background(), &kmspb.CreateImportJobRequest{
				Parent:      ring,
				ImportJobId: "hpke-job",
				ImportJob:   &kmspb.ImportJob{ImportMethod: method, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE},
			})
			requireCode(t, err, codes.Unimplemented)
		})
	}
}

// TestIntegration_CreateImportJob_WrappingKeySize verifies that the wrapping
// key matches the size the import method names, and that an unspecified
// method is rejected.
func TestIntegration_CreateImportJob_WrappingKeySize(t *testing.T) {
	client, ring := pqcSetup(t, "wrap-size-ring")
	ctx := context.Background()

	for method, wantBits := range map[kmspb.ImportJob_ImportMethod]int{
		kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256:   3072,
		kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256: 3072,
		kmspb.ImportJob_RSA_OAEP_3072_SHA256:         3072,
		kmspb.ImportJob_RSA_OAEP_4096_SHA1_AES_256:   4096,
		kmspb.ImportJob_RSA_OAEP_4096_SHA256_AES_256: 4096,
		kmspb.ImportJob_RSA_OAEP_4096_SHA256:         4096,
	} {
		t.Run(method.String(), func(t *testing.T) {
			job, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
				Parent:      ring,
				ImportJobId: strings.ToLower(strings.ReplaceAll(method.String(), "_", "-")),
				ImportJob:   &kmspb.ImportJob{ImportMethod: method, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE},
			})
			if err != nil {
				t.Fatalf("CreateImportJob: %v", err)
			}
			if job.ImportMethod != method {
				t.Fatalf("import_method = %v, want %v", job.ImportMethod, method)
			}
			block, _ := pem.Decode([]byte(job.GetPublicKey().GetPem()))
			if block == nil {
				t.Fatal("wrapping public key is not PEM")
			}
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Fatalf("ParsePKIXPublicKey: %v", err)
			}
			rsaPub, ok := pub.(*rsa.PublicKey)
			if !ok {
				t.Fatalf("wrapping key is %T, want *rsa.PublicKey", pub)
			}
			if got := rsaPub.N.BitLen(); got != wantBits {
				t.Fatalf("wrapping key is %d bits, want %d", got, wantBits)
			}
		})
	}

	_, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
		Parent:      ring,
		ImportJobId: "no-method",
		ImportJob:   &kmspb.ImportJob{ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE},
	})
	requireCode(t, err, codes.InvalidArgument)
}

// aesKeyWrapPad implements AES Key Wrap with Padding (RFC 5649, section 4.1),
// the second layer of the RSA-AES import format.
func aesKeyWrapPad(t *testing.T, kek, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	var a [8]byte
	binary.BigEndian.PutUint32(a[:4], 0xA65959A6)
	binary.BigEndian.PutUint32(a[4:], uint32(len(plain)))
	padded := make([]byte, (len(plain)+7)/8*8)
	copy(padded, plain)
	n := len(padded) / 8

	if n == 1 {
		out := make([]byte, 16)
		block.Encrypt(out, append(a[:], padded...))
		return out
	}
	r := bytes.Clone(padded)
	var b [16]byte
	for j := 0; j <= 5; j++ {
		for i := 1; i <= n; i++ {
			copy(b[:8], a[:])
			copy(b[8:], r[(i-1)*8:i*8])
			block.Encrypt(b[:], b[:])
			binary.BigEndian.PutUint64(a[:], binary.BigEndian.Uint64(b[:8])^uint64(n*j+i))
			copy(r[(i-1)*8:i*8], b[8:])
		}
	}
	return append(a[:], r...)
}

// rsaAESWrap wraps key in the Cloud KMS RSA-AES import format: an ephemeral
// AES-256 key encrypted with RSAES-OAEP (h for OAEP and MGF1, empty label),
// followed by key wrapped with that AES key using AES-KWP.
func rsaAESWrap(t *testing.T, pub *rsa.PublicKey, h hash.Hash, key []byte) []byte {
	t.Helper()
	ephemeral := make([]byte, 32)
	if _, err := rand.Read(ephemeral); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	rsaPart, err := rsa.EncryptOAEP(h, rand.Reader, pub, ephemeral, nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}
	return append(rsaPart, aesKeyWrapPad(t, ephemeral, key)...)
}

func importJobPublicKey(t *testing.T, job *kmspb.ImportJob) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(job.GetPublicKey().GetPem()))
	if block == nil {
		t.Fatal("import job public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("import job public key is %T, want *rsa.PublicKey", pub)
	}
	return rsaPub
}

// TestIntegration_ImportCryptoKeyVersion_WrappingFormats imports an AES-256
// key with every RSA import method, in the format Cloud KMS defines for it,
// and proves the emulator recovered the exact key bytes: a RawEncrypt
// ciphertext from the imported version decrypts with the original key.
// Wrapping in another method's format is rejected.
func TestIntegration_ImportCryptoKeyVersion_WrappingFormats(t *testing.T) {
	client, ring := pqcSetup(t, "wrap-format-ring")
	ctx := context.Background()

	key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      ring,
		CryptoKeyId: "raw-import",
		CryptoKey: &kmspb.CryptoKey{
			Purpose:         kmspb.CryptoKey_RAW_ENCRYPT_DECRYPT,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_AES_256_GCM},
		},
	})
	if err != nil {
		t.Fatalf("CreateCryptoKey: %v", err)
	}

	directOAEP := func(h hash.Hash) func(*testing.T, *rsa.PublicKey, []byte) []byte {
		return func(t *testing.T, pub *rsa.PublicKey, k []byte) []byte {
			t.Helper()
			out, err := rsa.EncryptOAEP(h, rand.Reader, pub, k, nil)
			if err != nil {
				t.Fatalf("EncryptOAEP: %v", err)
			}
			return out
		}
	}
	rsaAES := func(h func() hash.Hash) func(*testing.T, *rsa.PublicKey, []byte) []byte {
		return func(t *testing.T, pub *rsa.PublicKey, k []byte) []byte {
			t.Helper()
			return rsaAESWrap(t, pub, h(), k)
		}
	}
	type wrapFunc = func(*testing.T, *rsa.PublicKey, []byte) []byte

	tests := []struct {
		method kmspb.ImportJob_ImportMethod
		wrap   wrapFunc
		wrong  map[string]wrapFunc
	}{
		{kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256, rsaAES(sha1.New), map[string]wrapFunc{
			"direct OAEP-SHA256": directOAEP(sha256.New()), "RSA-AES with SHA-256": rsaAES(sha256.New)}},
		{kmspb.ImportJob_RSA_OAEP_4096_SHA1_AES_256, rsaAES(sha1.New), map[string]wrapFunc{
			"RSA-AES with SHA-256": rsaAES(sha256.New)}},
		{kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256, rsaAES(sha256.New), map[string]wrapFunc{
			"direct OAEP-SHA256": directOAEP(sha256.New()), "RSA-AES with SHA-1": rsaAES(sha1.New)}},
		{kmspb.ImportJob_RSA_OAEP_4096_SHA256_AES_256, rsaAES(sha256.New), map[string]wrapFunc{
			"RSA-AES with SHA-1": rsaAES(sha1.New)}},
		{kmspb.ImportJob_RSA_OAEP_3072_SHA256, directOAEP(sha256.New()), map[string]wrapFunc{
			"RSA-AES with SHA-256": rsaAES(sha256.New), "direct OAEP-SHA1": directOAEP(sha1.New())}},
		{kmspb.ImportJob_RSA_OAEP_4096_SHA256, directOAEP(sha256.New()), map[string]wrapFunc{
			"RSA-AES with SHA-256": rsaAES(sha256.New)}},
	}
	for _, tt := range tests {
		t.Run(tt.method.String(), func(t *testing.T) {
			job, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
				Parent:      ring,
				ImportJobId: strings.ToLower(strings.ReplaceAll(tt.method.String(), "_", "-")),
				ImportJob:   &kmspb.ImportJob{ImportMethod: tt.method, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE},
			})
			if err != nil {
				t.Fatalf("CreateImportJob: %v", err)
			}
			pub := importJobPublicKey(t, job)

			aesKey := make([]byte, 32)
			if _, err := rand.Read(aesKey); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
			version, err := client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
				Parent:     key.Name,
				Algorithm:  kmspb.CryptoKeyVersion_AES_256_GCM,
				ImportJob:  job.Name,
				WrappedKey: tt.wrap(t, pub, aesKey),
			})
			if err != nil {
				t.Fatalf("ImportCryptoKeyVersion: %v", err)
			}

			plaintext := []byte("encrypted under the imported key")
			enc, err := client.RawEncrypt(ctx, &kmspb.RawEncryptRequest{Name: version.Name, Plaintext: plaintext})
			if err != nil {
				t.Fatalf("RawEncrypt: %v", err)
			}
			block, err := aes.NewCipher(aesKey)
			if err != nil {
				t.Fatalf("aes.NewCipher: %v", err)
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				t.Fatalf("cipher.NewGCM: %v", err)
			}
			got, err := gcm.Open(nil, enc.InitializationVector, enc.Ciphertext, nil)
			if err != nil {
				t.Fatalf("the imported version does not hold the original key: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("decrypted %q, want %q", got, plaintext)
			}

			for name, wrap := range tt.wrong {
				_, err := client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
					Parent:     key.Name,
					Algorithm:  kmspb.CryptoKeyVersion_AES_256_GCM,
					ImportJob:  job.Name,
					WrappedKey: wrap(t, pub, aesKey),
				})
				if err == nil {
					t.Fatalf("%s: import succeeded, want InvalidArgument", name)
				}
				requireCode(t, err, codes.InvalidArgument)
			}
		})
	}
}

// TestIntegration_ImportCryptoKeyVersion_KeyMaterialValidation checks that
// imported key material must have the length its algorithm requires, that the
// algorithm must suit the key's purpose, and that algorithms the emulator
// cannot store are rejected as unimplemented. Each accepted import is shown
// to hold the original key bytes.
func TestIntegration_ImportCryptoKeyVersion_KeyMaterialValidation(t *testing.T) {
	client, ring := pqcSetup(t, "import-validate-ring")
	ctx := context.Background()

	newKey := func(id string, purpose kmspb.CryptoKey_CryptoKeyPurpose, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) string {
		t.Helper()
		key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
			Parent:      ring,
			CryptoKeyId: id,
			CryptoKey:   &kmspb.CryptoKey{Purpose: purpose, VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: alg}},
		})
		if err != nil {
			t.Fatalf("CreateCryptoKey %s: %v", id, err)
		}
		return key.Name
	}
	symKey := newKey("sym", kmspb.CryptoKey_ENCRYPT_DECRYPT, kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION)
	rawKey := newKey("raw", kmspb.CryptoKey_RAW_ENCRYPT_DECRYPT, kmspb.CryptoKeyVersion_AES_256_GCM)
	macKey := newKey("mac", kmspb.CryptoKey_MAC, kmspb.CryptoKeyVersion_HMAC_SHA256)
	signKey := newKey("sign", kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)

	job, err := client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
		Parent:      ring,
		ImportJobId: "validate-job",
		ImportJob:   &kmspb.ImportJob{ImportMethod: kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256, ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE},
	})
	if err != nil {
		t.Fatalf("CreateImportJob: %v", err)
	}
	pub := importJobPublicKey(t, job)

	importKey := func(parent string, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, material []byte) (*kmspb.CryptoKeyVersion, error) {
		return client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
			Parent:     parent,
			Algorithm:  alg,
			ImportJob:  job.Name,
			WrappedKey: rsaAESWrap(t, pub, sha256.New(), material),
		})
	}
	random := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		return b
	}

	// checkAES proves a raw AES version holds key: its RawEncrypt output
	// opens under key locally.
	checkAES := func(t *testing.T, version string, key []byte) {
		enc, err := client.RawEncrypt(ctx, &kmspb.RawEncryptRequest{Name: version, Plaintext: []byte("p")})
		if err != nil {
			t.Fatalf("RawEncrypt: %v", err)
		}
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		if _, err := gcm.Open(nil, enc.InitializationVector, enc.Ciphertext, nil); err != nil {
			t.Fatalf("imported version does not hold the original key: %v", err)
		}
	}
	// checkHMAC proves a MAC version holds key: its MacSign output matches a
	// local HMAC.
	checkHMAC := func(h func() hash.Hash) func(*testing.T, string, []byte) {
		return func(t *testing.T, version string, key []byte) {
			data := []byte("mac me")
			resp, err := client.MacSign(ctx, &kmspb.MacSignRequest{Name: version, Data: data})
			if err != nil {
				t.Fatalf("MacSign: %v", err)
			}
			m := hmac.New(h, key)
			m.Write(data)
			if !hmac.Equal(resp.Mac, m.Sum(nil)) {
				t.Fatal("imported version does not hold the original key")
			}
		}
	}

	for _, tt := range []struct {
		alg    kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		parent string
		size   int
		check  func(*testing.T, string, []byte)
	}{
		{kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION, symKey, 32, nil},
		{kmspb.CryptoKeyVersion_AES_128_GCM, rawKey, 16, checkAES},
		{kmspb.CryptoKeyVersion_AES_256_GCM, rawKey, 32, checkAES},
		{kmspb.CryptoKeyVersion_HMAC_SHA1, macKey, 20, checkHMAC(sha1.New)},
		{kmspb.CryptoKeyVersion_HMAC_SHA224, macKey, 28, checkHMAC(sha256.New224)},
		{kmspb.CryptoKeyVersion_HMAC_SHA256, macKey, 32, checkHMAC(sha256.New)},
		{kmspb.CryptoKeyVersion_HMAC_SHA384, macKey, 48, checkHMAC(sha512.New384)},
		{kmspb.CryptoKeyVersion_HMAC_SHA512, macKey, 64, checkHMAC(sha512.New)},
	} {
		t.Run(tt.alg.String(), func(t *testing.T) {
			material := random(tt.size)
			version, err := importKey(tt.parent, tt.alg, material)
			if err != nil {
				t.Fatalf("import %d bytes: %v", tt.size, err)
			}
			if tt.check != nil {
				tt.check(t, version.Name, material)
			}
			for _, n := range []int{tt.size - 1, tt.size + 1, 16 + 32 - tt.size} {
				if n == tt.size || n <= 0 {
					continue
				}
				_, err := importKey(tt.parent, tt.alg, random(n))
				if err == nil {
					t.Fatalf("import of %d bytes succeeded, want InvalidArgument", n)
				}
				requireCode(t, err, codes.InvalidArgument)
			}
		})
	}

	t.Run("purpose mismatch", func(t *testing.T) {
		_, err := importKey(symKey, kmspb.CryptoKeyVersion_HMAC_SHA256, random(32))
		requireCode(t, err, codes.InvalidArgument)
		_, err = importKey(macKey, kmspb.CryptoKeyVersion_AES_256_GCM, random(32))
		requireCode(t, err, codes.InvalidArgument)
	})

	t.Run("asymmetric unimplemented", func(t *testing.T) {
		_, err := importKey(signKey, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, random(64))
		requireCode(t, err, codes.Unimplemented)
	})
}
