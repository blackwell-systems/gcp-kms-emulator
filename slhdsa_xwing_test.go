package gcp_kms_emulator_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/slhdsa"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/wrapperspb"

	gcp_kms_emulator "github.com/blackwell-systems/gcp-kms-emulator"
	"github.com/blackwell-systems/gcp-kms-emulator/internal/server"
)

// publicKeyIn fetches a version's public key in format and checks the
// response envelope.
func publicKeyIn(t *testing.T, client kmspb.KeyManagementServiceClient, version string, format kmspb.PublicKey_PublicKeyFormat, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) []byte {
	t.Helper()
	resp, err := client.GetPublicKey(context.Background(), &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: format})
	if err != nil {
		t.Fatalf("GetPublicKey %s: %v", format, err)
	}
	if resp.Algorithm != alg || resp.PublicKeyFormat != format || resp.Pem != "" {
		t.Fatalf("algorithm/format/pem = %v/%v/%q, want %v/%v/empty", resp.Algorithm, resp.PublicKeyFormat, resp.Pem, alg, format)
	}
	data := resp.GetPublicKey().GetData()
	if want := int64(crc32.Checksum(data, castagnoli)); resp.GetPublicKey().GetCrc32CChecksum().GetValue() != want {
		t.Fatalf("public_key crc32c = %d, want %d", resp.GetPublicKey().GetCrc32CChecksum().GetValue(), want)
	}
	return data
}

// hpkeExportFromSharedSecret runs the RFC 9180 base-mode key schedule with
// HKDF-SHA256 and the export-only AEAD on a KEM shared secret, and returns
// the exporter secret for exporterContext. It lets a test check a raw KEM
// shared secret against what crypto/hpke derived from its own encapsulation.
func hpkeExportFromSharedSecret(t *testing.T, sharedSecret []byte, kemID uint16, info []byte, exporterContext string, length int) []byte {
	t.Helper()
	suiteID := []byte("HPKE")
	suiteID = binary.BigEndian.AppendUint16(suiteID, kemID)
	suiteID = binary.BigEndian.AppendUint16(suiteID, 0x0001) // HKDF-SHA256
	suiteID = binary.BigEndian.AppendUint16(suiteID, 0xFFFF) // export-only AEAD

	labeledExtract := func(salt []byte, label string, ikm []byte) []byte {
		in := append(append(append([]byte("HPKE-v1"), suiteID...), label...), ikm...)
		out, err := hkdf.Extract(sha256.New, in, salt)
		if err != nil {
			t.Fatalf("hkdf.Extract: %v", err)
		}
		return out
	}
	labeledExpand := func(prk []byte, label string, info []byte, l int) []byte {
		in := binary.BigEndian.AppendUint16(nil, uint16(l))
		in = append(append(append(append(in, "HPKE-v1"...), suiteID...), label...), info...)
		out, err := hkdf.Expand(sha256.New, prk, string(in), l)
		if err != nil {
			t.Fatalf("hkdf.Expand: %v", err)
		}
		return out
	}

	ksContext := append([]byte{0}, labeledExtract(nil, "psk_id_hash", nil)...)
	ksContext = append(ksContext, labeledExtract(nil, "info_hash", info)...)
	secret := labeledExtract(sharedSecret, "secret", nil)
	exporterSecret := labeledExpand(secret, "exp", ksContext, sha256.Size)
	return labeledExpand(exporterSecret, "sec", []byte(exporterContext), length)
}

// TestIntegration_XWing_Decapsulate checks X-Wing decapsulation against two
// independent clients: Go's crypto/hpke MLKEM768-X25519 KEM (X-Wing), whose
// HPKE exporter secret must match one derived from the emulator's shared
// secret, and circl's X-Wing implementation.
func TestIntegration_XWing_Decapsulate(t *testing.T) {
	client, ring := pqcSetup(t, "xwing-ring")
	ctx := context.Background()
	alg := kmspb.CryptoKeyVersion_KEM_XWING
	key := createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, alg)
	version := key.Primary.Name

	pub := publicKeyIn(t, client, version, kmspb.PublicKey_XWING_RAW_BYTES, alg)
	if len(pub) != xwing.PublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(pub), xwing.PublicKeySize)
	}

	t.Run("crypto/hpke client", func(t *testing.T) {
		kem := hpke.MLKEM768X25519()
		pk, err := kem.NewPublicKey(pub)
		if err != nil {
			t.Fatalf("hpke NewPublicKey: %v", err)
		}
		info := []byte("emulator x-wing check")
		enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
		if err != nil {
			t.Fatalf("hpke.NewSender: %v", err)
		}
		want, err := sender.Export("exporter", 32)
		if err != nil {
			t.Fatalf("Export: %v", err)
		}

		resp, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{
			Name:             version,
			Ciphertext:       enc,
			CiphertextCrc32C: wrapperspb.Int64(int64(crc32.Checksum(enc, castagnoli))),
		})
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !resp.VerifiedCiphertextCrc32C || resp.ProtectionLevel != kmspb.ProtectionLevel_SOFTWARE {
			t.Fatalf("verified/protection = %v/%v", resp.VerifiedCiphertextCrc32C, resp.ProtectionLevel)
		}
		got := hpkeExportFromSharedSecret(t, resp.SharedSecret, kem.ID(), info, "exporter", 32)
		if !bytes.Equal(got, want) {
			t.Fatal("shared secret does not match crypto/hpke's X-Wing encapsulation")
		}
	})

	t.Run("circl client", func(t *testing.T) {
		secret, ciphertext, err := xwing.Encapsulate(pub, nil)
		if err != nil {
			t.Fatalf("xwing.Encapsulate: %v", err)
		}
		resp, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version, Ciphertext: ciphertext})
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(resp.SharedSecret, secret) {
			t.Fatal("shared secret does not match circl's encapsulation")
		}
		if want := int64(crc32.Checksum(secret, castagnoli)); resp.GetSharedSecretCrc32C() != want {
			t.Errorf("shared_secret_crc32c = %d, want %d", resp.GetSharedSecretCrc32C(), want)
		}

		tampered := bytes.Clone(ciphertext)
		tampered[0] ^= 0xff
		resp, err = client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version, Ciphertext: tampered})
		if err != nil {
			t.Fatalf("Decapsulate tampered: %v", err)
		}
		if bytes.Equal(resp.SharedSecret, secret) {
			t.Fatal("tampered ciphertext decapsulated to the original secret")
		}

		for _, ct := range [][]byte{ciphertext[1:], append(bytes.Clone(ciphertext), 0)} {
			_, err := client.Decapsulate(ctx, &kmspb.DecapsulateRequest{Name: version, Ciphertext: ct})
			requireCode(t, err, codes.InvalidArgument)
		}
	})

	for _, format := range []kmspb.PublicKey_PublicKeyFormat{
		kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED,
		kmspb.PublicKey_NIST_PQC,
		kmspb.PublicKey_PEM,
		kmspb.PublicKey_DER,
	} {
		t.Run("format "+format.String(), func(t *testing.T) {
			_, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: format})
			requireCode(t, err, codes.InvalidArgument)
		})
	}
}

func TestIntegration_SLHDSA_SignVerify(t *testing.T) {
	client, ring := pqcSetup(t, "slhdsa-ring")
	ctx := context.Background()
	alg := kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S
	key := createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, alg)
	version := key.Primary.Name

	raw := publicKeyIn(t, client, version, kmspb.PublicKey_NIST_PQC, alg)
	var pub slhdsa.PublicKey
	pub.ID = slhdsa.SHA2_128s
	if err := pub.UnmarshalBinary(raw); err != nil {
		t.Fatalf("UnmarshalBinary public key (%d bytes): %v", len(raw), err)
	}

	data := []byte("pure SLH-DSA signs the message itself")
	resp, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name: version, Data: data, DataCrc32C: wrapperspb.Int64(int64(crc32.Checksum(data, castagnoli))),
	})
	if err != nil {
		t.Fatalf("AsymmetricSign: %v", err)
	}
	if !resp.VerifiedDataCrc32C {
		t.Error("verified_data_crc32c = false, want true")
	}
	// Pure SLH-DSA with an empty context, as Cloud KMS signs.
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(data), resp.Signature, nil) {
		t.Fatal("signature does not verify over the raw data")
	}
	if slhdsa.Verify(&pub, slhdsa.NewMessage(data), resp.Signature, []byte("ctx")) {
		t.Fatal("signature unexpectedly verifies with a non-empty context")
	}
	ph, err := slhdsa.NewPreHashWithHash(crypto.SHA256)
	if err != nil {
		t.Fatalf("NewPreHashWithHash: %v", err)
	}
	_, _ = ph.Write(data)
	phMsg, err := ph.BuildMessage()
	if err != nil {
		t.Fatalf("BuildMessage: %v", err)
	}
	if slhdsa.Verify(&pub, phMsg, resp.Signature, nil) {
		t.Fatal("signature unexpectedly verifies as pre-hash SLH-DSA")
	}

	sum := sha256.Sum256(data)
	_, err = client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: version, Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: sum[:]}}})
	requireCode(t, err, codes.InvalidArgument)

	for _, format := range []kmspb.PublicKey_PublicKeyFormat{
		kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED,
		kmspb.PublicKey_PEM,
		kmspb.PublicKey_DER,
		kmspb.PublicKey_XWING_RAW_BYTES,
	} {
		_, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: format})
		if err == nil {
			t.Fatalf("GetPublicKey %s succeeded, want InvalidArgument", format)
		}
		requireCode(t, err, codes.InvalidArgument)
	}
}

func TestIntegration_SLHDSA_XWing_PersistenceAcrossRestart(t *testing.T) {
	t.Setenv(server.DataDirEnv, t.TempDir())
	ctx := context.Background()
	const ring = "projects/test/locations/global/keyRings/slh-xwing-persisted"
	kemVersion := ring + "/cryptoKeys/kem-xwing/cryptoKeyVersions/1"
	slhVersion := ring + "/cryptoKeys/pq-sign-slh-dsa-sha2-128s/cryptoKeyVersions/1"

	var secret, ciphertext, slhPub []byte
	if !t.Run("first run", func(t *testing.T) {
		_, lis, cleanup := setupTestServer(t)
		defer cleanup()
		conn, connCleanup := setupTestClient(t, lis)
		defer connCleanup()
		client := kmspb.NewKeyManagementServiceClient(conn)
		if _, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{Parent: "projects/test/locations/global", KeyRingId: "slh-xwing-persisted"}); err != nil {
			t.Fatalf("CreateKeyRing: %v", err)
		}
		createPQCKey(t, client, ring, kmspb.CryptoKey_KEY_ENCAPSULATION, kmspb.CryptoKeyVersion_KEM_XWING)
		createPQCKey(t, client, ring, kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S)
		pub := publicKeyIn(t, client, kemVersion, kmspb.PublicKey_XWING_RAW_BYTES, kmspb.CryptoKeyVersion_KEM_XWING)
		var err error
		secret, ciphertext, err = xwing.Encapsulate(pub, nil)
		if err != nil {
			t.Fatalf("xwing.Encapsulate: %v", err)
		}
		slhPub = publicKeyIn(t, client, slhVersion, kmspb.PublicKey_NIST_PQC, kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S)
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
		t.Fatal("restored X-Wing key recovered a different secret")
	}

	if got := publicKeyIn(t, client, slhVersion, kmspb.PublicKey_NIST_PQC, kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S); !bytes.Equal(got, slhPub) {
		t.Fatal("restored SLH-DSA key has a different public key")
	}
	var pub slhdsa.PublicKey
	pub.ID = slhdsa.SHA2_128s
	if err := pub.UnmarshalBinary(slhPub); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	data := []byte("signed after restart")
	sig, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: slhVersion, Data: data})
	if err != nil {
		t.Fatalf("AsymmetricSign after restart: %v", err)
	}
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(data), sig.Signature, nil) {
		t.Fatal("signature from restored SLH-DSA key does not verify")
	}
}

// TestREST_XWing drives X-Wing key creation, public key export and
// decapsulation through the REST gateway.
func TestREST_XWing(t *testing.T) {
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

	post := func(path, body string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, decodeJSON(t, resp)
	}
	get := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, decodeJSON(t, resp)
	}

	const ring = "/v1/projects/rest/locations/global/keyRings/xwing-ring"
	if code, out := post("/v1/projects/rest/locations/global/keyRings?keyRingId=xwing-ring", `{}`); code != 200 {
		t.Fatalf("CreateKeyRing: %d %v", code, out)
	}
	if code, out := post(ring+"/cryptoKeys?cryptoKeyId=xw", `{"purpose":"KEY_ENCAPSULATION","versionTemplate":{"algorithm":"KEM_XWING"}}`); code != 200 {
		t.Fatalf("CreateCryptoKey: %d %v", code, out)
	}
	version := ring + "/cryptoKeys/xw/cryptoKeyVersions/1"
	code, out := get(version + "/publicKey?publicKeyFormat=XWING_RAW_BYTES")
	if code != 200 || out["publicKeyFormat"] != "XWING_RAW_BYTES" {
		t.Fatalf("GetPublicKey: %d %v", code, out)
	}
	pubField, _ := out["publicKey"].(map[string]any)
	pub, err := base64.StdEncoding.DecodeString(pubField["data"].(string))
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	secret, ciphertext, err := xwing.Encapsulate(pub, nil)
	if err != nil {
		t.Fatalf("xwing.Encapsulate: %v", err)
	}
	code, out = post(version+":decapsulate", `{"ciphertext":"`+base64.StdEncoding.EncodeToString(ciphertext)+`"}`)
	if code != 200 {
		t.Fatalf("decapsulate: %d %v", code, out)
	}
	got, err := base64.StdEncoding.DecodeString(out["sharedSecret"].(string))
	if err != nil {
		t.Fatalf("decode shared secret: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("REST decapsulate returned a different secret")
	}
}

func decodeJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	out := map[string]any{}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v (%s)", err, buf.String())
	}
	return out
}
