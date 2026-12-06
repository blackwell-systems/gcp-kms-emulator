# GCP KMS Emulator

<p align="center">
  <img src="assets/social-preview.png" alt="GCP KMS Emulator: a local emulator for Cloud KMS development and testing, with post-quantum support" width="820">
</p>

[![Blackwell Systems](https://raw.githubusercontent.com/blackwell-systems/blackwell-docs-theme/main/badge-trademark.svg)](https://github.com/blackwell-systems)
[![Go Reference](https://pkg.go.dev/badge/github.com/blackwell-systems/gcp-kms-emulator.svg)](https://pkg.go.dev/github.com/blackwell-systems/gcp-kms-emulator)
[![Go Version](https://img.shields.io/badge/go-1.27+-blue.svg)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> A local Cloud KMS for tests and development: real cryptography, Cloud KMS behavior, post-quantum keys, and optional IAM enforcement.

Point your Cloud KMS client at the emulator instead of Google's service. It speaks gRPC and REST, needs no GCP credentials, and starts in milliseconds.

- **Behaves like Cloud KMS where your tests can tell.** Keys are real AES, RSA, ECDSA, Ed25519 and post-quantum keys, not mocks. Status codes, error messages, CRC32C checksums and key import formats match Cloud KMS. 29 of the 35 Cloud KMS methods are implemented.
- **Post-quantum keys.** ML-KEM, X-Wing, ML-DSA and SLH-DSA, so you can test a move off RSA and EC keys before you touch production.
- **Can fail on permissions, like production.** With the [IAM Emulator](https://github.com/blackwell-systems/gcp-iam-emulator), each request is checked against an IAM policy before it runs, so a missing role fails in CI instead of in production. Emulators without this allow every request.
- **gRPC, REST and Docker.** Use the Go SDK, or any language over REST. Images for gRPC, REST, or both.

Used by the [Akash Network console](https://github.com/akash-network/console) in its development environment.

## Quick start

### Run the emulator

With Docker:

```bash
docker run -p 9090:9090 -p 8080:8080 ghcr.io/blackwell-systems/gcp-kms-emulator-dual
```

| Image | Serves | Ports |
|-------|--------|-------|
| `ghcr.io/blackwell-systems/gcp-kms-emulator` | gRPC | 9090 |
| `ghcr.io/blackwell-systems/gcp-kms-emulator-rest` | REST | 8080 |
| `ghcr.io/blackwell-systems/gcp-kms-emulator-dual` | gRPC and REST | 9090, 8080 |

Images are tagged `latest` and by version (`0.11.0`, `0.11`, `0`). Pin a version in CI.

Or with Go 1.27 or later:

```bash
go install github.com/blackwell-systems/gcp-kms-emulator/cmd/server-dual@latest
server-dual    # gRPC on 9090, REST on 8080
```

`cmd/server` (gRPC only) and `cmd/server-rest` (REST only) install the other variants. Ports and other settings are in [Configuration](docs/REFERENCE.md#configuration).

### Use it from Go

Connect the official client to the emulator. Everything after that is the normal Cloud KMS API.

```go
package main

import (
	"context"
	"fmt"
	"log"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	ctx := context.Background()

	conn, err := grpc.NewClient("localhost:9090", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	client, err := kms.NewKeyManagementClient(ctx, option.WithGRPCConn(conn))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ring, err := client.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{
		Parent:    "projects/my-project/locations/global",
		KeyRingId: "my-ring",
	})
	if err != nil {
		log.Fatal(err)
	}
	key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      ring.Name,
		CryptoKeyId: "my-key",
		CryptoKey:   &kmspb.CryptoKey{Purpose: kmspb.CryptoKey_ENCRYPT_DECRYPT},
	})
	if err != nil {
		log.Fatal(err)
	}
	enc, err := client.Encrypt(ctx, &kmspb.EncryptRequest{Name: key.Name, Plaintext: []byte("hello")})
	if err != nil {
		log.Fatal(err)
	}
	dec, err := client.Decrypt(ctx, &kmspb.DecryptRequest{Name: key.Name, Ciphertext: enc.Ciphertext})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(dec.Plaintext)) // hello
}
```

### Use it over REST

The REST API uses the same paths and JSON as Cloud KMS. Binary fields are base64-encoded.

```bash
BASE=http://localhost:8080/v1/projects/my-project/locations/global

curl -X POST "$BASE/keyRings?keyRingId=my-ring"

curl -X POST "$BASE/keyRings/my-ring/cryptoKeys?cryptoKeyId=my-key" \
  -H "Content-Type: application/json" -d '{"purpose": "ENCRYPT_DECRYPT"}'

curl -X POST "$BASE/keyRings/my-ring/cryptoKeys/my-key:encrypt" \
  -H "Content-Type: application/json" -d "{\"plaintext\": \"$(printf hello | base64)\"}"

curl -X POST "$BASE/keyRings/my-ring/cryptoKeys/my-key:decrypt" \
  -H "Content-Type: application/json" -d '{"ciphertext": "<ciphertext from encrypt>"}'
```

## What's supported

| Area | Methods | Algorithms |
|------|---------|------------|
| Key rings, keys, versions | Create, get, list, update, destroy, restore | |
| Symmetric | `Encrypt`, `Decrypt`, `RawEncrypt`, `RawDecrypt` | AES-256-GCM (`GOOGLE_SYMMETRIC_ENCRYPTION`), `AES_128_GCM`, `AES_256_GCM` |
| Signing | `AsymmetricSign`, `GetPublicKey` | RSA PKCS #1, ECDSA P-256 and P-384, secp256k1, Ed25519, ML-DSA (including external-mu), SLH-DSA |
| Decryption | `AsymmetricDecrypt`, `GetPublicKey` | RSA-OAEP |
| Key encapsulation | `Decapsulate`, `GetPublicKey` | ML-KEM-768, ML-KEM-1024, X-Wing |
| MAC | `MacSign`, `MacVerify` | HMAC-SHA1, SHA-224, SHA-256, SHA-384, SHA-512 |
| Key import | `CreateImportJob`, `ImportCryptoKeyVersion`, ... | The six RSA import methods, in Cloud KMS wrapping formats |
| Other | `GenerateRandomBytes` | |

Not yet implemented:

- `DeleteCryptoKey`, `DeleteCryptoKeyVersion`, `GetRetiredResource`, `ListRetiredResources`, `ImportTrustedKeyWrappedCryptoKeyVersion`, `ExportTrustedKeyWrappedCryptoKeyVersion`
- RSA-PSS and raw PKCS #1 signing
- Pre-hash SLH-DSA (`PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`) and the quantum-safe `HPKE_KEM_*` import methods
- Importing asymmetric keys
- `HSM` and `EXTERNAL` protection levels: every key is `SOFTWARE`

The [reference](docs/REFERENCE.md) lists every algorithm, the input rules for each, key import formats, version states, CRC32C fields, error codes and IAM permissions.

## Post-quantum keys

Cloud KMS offers the NIST post-quantum algorithms, and the emulator implements all but one of them:

- **Key encapsulation:** `ML_KEM_768`, `ML_KEM_1024` and `KEM_XWING` (X25519 plus ML-KEM-768), with purpose `KEY_ENCAPSULATION`. You fetch the public key, encapsulate on the client (Go's `crypto/mlkem` and `crypto/hpke` both work), and recover the shared secret with `Decapsulate`.
- **Signing:** `PQ_SIGN_ML_DSA_44`, `_65` and `_87`, their `_EXTERNAL_MU` variants, and `PQ_SIGN_SLH_DSA_SHA2_128S`, with purpose `ASYMMETRIC_SIGN`.
- **Not supported:** pre-hash SLH-DSA (`PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`).

The main difference from RSA and EC keys: `GetPublicKey` needs `public_key_format` (`NIST_PQC`, or `XWING_RAW_BYTES` for X-Wing), and the key comes back in `public_key.data` rather than `pem`.

```bash
BASE=http://localhost:8080/v1/projects/my-project/locations/global/keyRings/my-ring

curl -X POST "$BASE/cryptoKeys?cryptoKeyId=kem-key" \
  -H "Content-Type: application/json" \
  -d '{"purpose": "KEY_ENCAPSULATION", "versionTemplate": {"algorithm": "ML_KEM_768"}}'

curl "$BASE/cryptoKeys/kem-key/cryptoKeyVersions/1/publicKey?publicKeyFormat=NIST_PQC"

curl -X POST "$BASE/cryptoKeys/kem-key/cryptoKeyVersions/1:decapsulate" \
  -H "Content-Type: application/json" -d '{"ciphertext": "<ciphertext from client-side encapsulation>"}'
```

Signing input rules, formats and the status codes the emulator assumes where Google documents none are in the [reference](docs/REFERENCE.md#post-quantum-cryptography).

## IAM enforcement

IAM enforcement is off by default. Turn it on, and every request is checked against the [IAM Emulator](https://github.com/blackwell-systems/gcp-iam-emulator)'s policy before it runs. The caller needs the permission Cloud KMS requires for that method, such as `cloudkms.cryptoKeyVersions.useToEncrypt` to encrypt. A test that lacks a role then fails the way production would.

Use gcp-iam-emulator v0.11.0 or later: its built-in Cloud KMS roles grant the permission names this emulator checks.

### Run it with the IAM emulator

```yaml
# docker-compose.yml
services:
  iam:
    image: ghcr.io/blackwell-systems/gcp-iam-emulator:latest
    command: ["--config", "/policy.yaml"]
    volumes:
      - ./policy.yaml:/policy.yaml
  kms:
    image: ghcr.io/blackwell-systems/gcp-kms-emulator-dual:latest
    environment:
      IAM_MODE: strict
      IAM_EMULATOR_HOST: iam:8080
    ports:
      - "9090:9090"
      - "8080:8080"
    depends_on:
      - iam
```

```yaml
# policy.yaml
projects:
  my-project:
    bindings:
      - role: roles/cloudkms.admin          # manage keys
        members:
          - serviceAccount:ci@my-project.iam.gserviceaccount.com
      - role: roles/cloudkms.cryptoOperator # use keys
        members:
          - serviceAccount:ci@my-project.iam.gserviceaccount.com
```

As in Cloud KMS, `roles/cloudkms.admin` manages keys but cannot use them, so pair it with `roles/cloudkms.cryptoOperator` or a narrower role such as `roles/cloudkms.cryptoKeyEncrypterDecrypter` or `roles/cloudkms.signerVerifier`. The [reference](docs/REFERENCE.md#iam-permissions) lists the permission each method checks.

Without Docker, both emulators default to port 8080 (IAM for gRPC, this emulator for REST), so move one of them:

```bash
IAM_MODE=strict IAM_EMULATOR_HOST=localhost:8080 server-dual --http-port 8082
```

To run IAM, Secret Manager and KMS emulators together from one policy file, use the [GCP IAM Control Plane](https://github.com/blackwell-systems/gcp-iam-control-plane).

### Say who is calling

Set the principal on each request:

```go
ctx = metadata.AppendToOutgoingContext(ctx, "x-emulator-principal", "serviceAccount:ci@my-project.iam.gserviceaccount.com")
```

```bash
curl -H "X-Emulator-Principal: serviceAccount:ci@my-project.iam.gserviceaccount.com" ...
```

A request without a principal is checked without one, and the policy normally denies it.

### Modes

| Situation | `off` (default) | `permissive` | `strict` |
|-----------|-----------------|--------------|----------|
| Permission granted | Allowed | Allowed | Allowed |
| Permission missing | Allowed | `PERMISSION_DENIED` | `PERMISSION_DENIED` |
| IAM emulator unreachable | Allowed | Allowed (fails open) | `UNAVAILABLE` (fails closed) |

Use `strict` in CI, so an unreachable IAM emulator fails the build instead of letting every request through.

Set `IAM_TRACE=true` to log each decision: the method, permission, resource, principal and outcome.

Enforcement is scoped to catching authorization bugs: missing permissions, wrong role bindings, and unauthorized destructive operations. It does not model every detail of GCP IAM; define custom roles in `policy.yaml` for anything the built-in roles don't cover.

## Docker

The published images are listed under [Quick start](#run-the-emulator). To build them yourself:

```bash
make docker    # builds gcp-kms-emulator:grpc, :rest and :dual

# or one variant
docker build --build-arg VARIANT=dual -t gcp-kms-emulator:dual .
```

### Keep keys across restarts

Keys live in memory by default, so every restart creates new keys, and anything encrypted under the old ones can no longer be decrypted. Set `GCP_KMS_DATA_DIR` to keep the state on disk: the server restores it on startup and rewrites `state.json` after every change. The images provide `/data` for a volume:

```bash
docker run -p 9090:9090 -p 8080:8080 \
  -e GCP_KMS_DATA_DIR=/data -v kms-data:/data \
  ghcr.io/blackwell-systems/gcp-kms-emulator-dual
```

`state.json` holds private keys in plaintext, with mode `0600`. If the file exists but can't be read, the server refuses to start rather than overwrite it. Delete the file or the volume to start fresh.

### In CI

GitHub Actions:

```yaml
services:
  gcp-kms:
    image: ghcr.io/blackwell-systems/gcp-kms-emulator-dual:0.11.0
    ports:
      - 9090:9090
      - 8080:8080
```

## Security

The emulator uses real cryptography, but its keys live in memory, or in a plaintext state file when `GCP_KMS_DATA_DIR` is set. Use it to test code, never to protect real data.

## Related projects

- [GCP IAM Control Plane](https://github.com/blackwell-systems/gcp-iam-control-plane): CLI that runs the IAM, Secret Manager and KMS emulators together
- [GCP IAM Emulator](https://github.com/blackwell-systems/gcp-iam-emulator): the policy engine behind IAM enforcement
- [GCP Secret Manager Emulator](https://github.com/blackwell-systems/gcp-secret-manager-emulator): Secret Manager with the same IAM enforcement
- [gcp-emulator-auth](https://github.com/blackwell-systems/gcp-emulator-auth): the IAM enforcement library these emulators share

## Who's using this?

If you use this emulator in CI, locally or in a test harness, I'd like to hear about it: what it caught, what's missing, and what still gets in the way. Open an issue or a discussion, or email dayna@blackwell-systems.com.

## Maintained by

**Dayna Blackwell**, founder of Blackwell Systems, which builds reference infrastructure for cloud-native development.

[GitHub](https://github.com/blackwell-systems) · [LinkedIn](https://linkedin.com/in/daynablackwell) · [Blog](https://blog.blackwell-systems.com)

## License

Apache 2.0. See [LICENSE](LICENSE).
