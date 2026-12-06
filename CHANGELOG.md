# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.0] - 2026-12-06

IAM enforcement now checks the permission names Cloud KMS documents, and scheduled destruction completes. **Read Breaking changes before upgrading; IAM-enforced setups need gcp-iam-emulator v0.11.0.**

### Breaking changes

1. **IAM enforcement checks the permission names Cloud KMS documents.** Seven methods checked names that Cloud KMS doesn't use:
   - `Encrypt` and `RawEncrypt`: `cloudkms.cryptoKeyVersions.useToEncrypt` (was `cloudkms.cryptoKeys.encrypt` for `Encrypt`)
   - `Decrypt`: `cloudkms.cryptoKeyVersions.useToDecrypt` (was `cloudkms.cryptoKeys.decrypt`)
   - `MacSign`: `cloudkms.cryptoKeyVersions.useToSign` (was `useToMacSign`)
   - `MacVerify`: `cloudkms.cryptoKeyVersions.useToVerify` (was `useToMacVerify`)
   - `RestoreCryptoKeyVersion`: `cloudkms.cryptoKeyVersions.restore` (was `cryptoKeyVersions.update`)
   - `ImportCryptoKeyVersion`: also checks `cloudkms.importJobs.useToImport` on the import job
   - `GetImportJob`: checked on the import job instead of its key ring

   **Upgrade:** use gcp-iam-emulator v0.11.0 or later, whose built-in Cloud KMS roles grant these names, and rename the permissions in any custom roles. Only `IAM_MODE=permissive` or `strict` is affected.
2. **In strict mode, an unreachable IAM emulator returns `UNAVAILABLE`** instead of `INTERNAL`.
3. **`destroy_scheduled_duration` is honored and immutable.** `CreateCryptoKey` accepts it (24 hours to 120 days; 30 days by default) and returns `INVALID_ARGUMENT` outside that range; `UpdateCryptoKey` of it returns `INVALID_ARGUMENT`. It used to be ignored at creation and changeable later.

### Fixed

- Versions scheduled for destruction become `DESTROYED` when their destroy time passes: key material is discarded, `destroy_event_time` is set, and they can no longer be restored. They used to stay `DESTROY_SCHEDULED` forever. Destruction is scheduled by the key's `destroy_scheduled_duration` instead of a fixed 30 days.
- `GetCryptoKeyVersion`, `ListCryptoKeyVersions` and the other version responses include `destroy_time` and `destroy_event_time`; only `DestroyCryptoKeyVersion` returned `destroy_time`
- Restoring a version clears its destroy time
- `AsymmetricDecrypt` with an invalid ciphertext returns `INVALID_ARGUMENT` ("Decryption failed: the ciphertext is invalid."), not `INTERNAL`
- `IAM_TRACE=true` logs each IAM decision; it was read but had no effect

### Documentation

- The README is reorganized around a quick start that uses the published `ghcr.io` images, with the detailed reference moved to `docs/REFERENCE.md` (formerly `docs/FEATURES.md`)
- Fixed examples that did not work as written: Docker image names, the CI service image, and the IAM example, where both emulators defaulted to port 8080
- The IAM permission table lists all 29 methods; it listed 15
- Removed inaccurate claims, including deterministic encryption and version states the emulator never reaches, and documented the configuration variables

## [0.11.0] - 2026-12-06

Post-quantum keys (ML-KEM, X-Wing, ML-DSA, SLH-DSA) and key import that matches Cloud KMS. **Read Breaking changes before upgrading from v0.10.x.**

### Breaking changes

1. **Key import with an `*_AES_256` method needs the Cloud KMS RSA-AES wrapping format.**
   - **Before:** for every import method, the emulator expected the target key encrypted directly with RSA-OAEP SHA-256.
   - **Now:** `ImportCryptoKeyVersion` unwraps the format each method defines, as Cloud KMS does:
     - `RSA_OAEP_{3072,4096}_{SHA1,SHA256}_AES_256`: a fresh 32-byte AES key encrypted with RSA-OAEP (the named hash for both OAEP and MGF1, empty label), followed by the target key wrapped with that AES key using AES-KWP (RFC 5649). This is what gcloud, Tink and PKCS #11 `CKM_RSA_AES_KEY_WRAP` produce.
     - `RSA_OAEP_{3072,4096}_SHA256`: unchanged, the target key encrypted directly with RSA-OAEP SHA-256.
   - **Symptom:** `INVALID_ARGUMENT: failed to unwrap key: the wrapped key material is invalid`.
   - **Quickest fix:** if your code wraps with `rsa.EncryptOAEP(sha256.New(), ...)`, create the import job with `RSA_OAEP_3072_SHA256` or `RSA_OAEP_4096_SHA256` instead. Nothing else changes, and that format works for symmetric keys.
   - **Alternative:** produce the RSA-AES format, so the same code also works against Cloud KMS. See [Key wrapping](https://docs.cloud.google.com/kms/docs/key-wrapping).
2. **Import job wrapping keys are the size the method names**, 3072 or 4096 bits; they were always 2048. Code that assumes a 2048-bit key or a 256-byte RSA ciphertext must use the key's actual size.
3. **`CreateImportJob` requires `import_method`.** Leaving it unset returns `INVALID_ARGUMENT`.
4. **`ImportCryptoKeyVersion` validates the key material.**
   - Key material of the wrong length for the algorithm returns `INVALID_ARGUMENT`. So does an algorithm the key's purpose cannot use.
   - Asymmetric and other unsupported algorithms return `UNIMPLEMENTED`.
   - All of these used to create a version that failed only when used.
5. **`GetPublicKey` honors `public_key_format`.**
   - With `PEM` or `DER` set explicitly, the key is now returned in `public_key.data`, and `pem` is empty, as in Cloud KMS. Before, the format was ignored and `pem` was always set.
   - Requests that leave the format unset still get `pem`.
   - The wrong-purpose error message now lists `KEY_ENCAPSULATION` among the allowed purposes.
6. **Creating a key or version checks the purpose against the algorithm for KEM and PQC algorithms.**
   - `KEY_ENCAPSULATION` keys need ML-KEM or X-Wing. One with no algorithm used to become a symmetric key silently.
   - ML-KEM and X-Wing need `KEY_ENCAPSULATION`.
   - ML-DSA and SLH-DSA need `ASYMMETRIC_SIGN`.
   - Other combinations return `INVALID_ARGUMENT`.
7. **Go 1.27 is required to build or import the module.**
   - Dependencies move to `cloud.google.com/go/kms` v1.37.0 and `google.golang.org/grpc` v1.84.0, and `github.com/cloudflare/circl` is new.
   - The Docker images need no change on your side.

### Added

- Post-quantum key encapsulation: `ML_KEM_768` and `ML_KEM_1024` keys with the `KEY_ENCAPSULATION` purpose, and the `Decapsulate` method (previously `UNIMPLEMENTED`), over gRPC and REST, with CRC32C integrity fields
- Post-quantum signing: `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65` and `PQ_SIGN_ML_DSA_87` sign raw `data`; their `_EXTERNAL_MU` variants sign a caller-computed message representative sent as `digest.external_mu`
- `GetPublicKey` honors `public_key_format`: `NIST_PQC` for ML-KEM, ML-DSA and SLH-DSA, `XWING_RAW_BYTES` for X-Wing, `PEM` and `DER` for ML-DSA and classical keys, returned in the `public_key` field. PQC keys require a format, as in Cloud KMS.
- Hybrid key encapsulation: `KEM_XWING` (X25519 plus ML-KEM-768) keys with the `KEY_ENCAPSULATION` purpose, `GetPublicKey` in the `XWING_RAW_BYTES` format, and `Decapsulate`. Interoperates with Go's `crypto/hpke` `MLKEM768X25519` and with `cloudflare/circl`.
- Hash-based signing: `PQ_SIGN_SLH_DSA_SHA2_128S` (pure SLH-DSA, FIPS 205) signs raw `data`; its public key is exported as `NIST_PQC`. The pre-hash `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256` is not supported.
- ML-KEM, ML-DSA, X-Wing and SLH-DSA keys persist across restarts with `GCP_KMS_DATA_DIR`
- Dependency: `github.com/cloudflare/circl` for SLH-DSA and X-Wing, which the Go standard library does not provide as raw primitives

### Fixed

- `CreateImportJob` issues a wrapping key of the size the import method names (3072 or 4096 bits); it always issued RSA-2048. Wrapping keys are now generated without holding the storage lock, so a slow 4096-bit generation does not stall other requests.
- `CreateImportJob` with no `import_method` returns `INVALID_ARGUMENT`, since Cloud KMS requires the field
- `ImportCryptoKeyVersion` unwraps keys in the format the import job's method defines, so keys wrapped by gcloud, Tink or Google's documented OpenSSL steps now import:
  - `RSA_OAEP_*_SHA1_AES_256` and `RSA_OAEP_*_SHA256_AES_256`: RSA-OAEP of an ephemeral AES-256 key (SHA-1 or SHA-256 for both OAEP and MGF1) followed by AES-KWP (RFC 5649) of the target key
  - `RSA_OAEP_*_SHA256`: the target key encrypted directly with RSA-OAEP SHA-256

  This is a breaking change for code that wrapped `*_AES_256` keys with plain RSA-OAEP; see Breaking changes, item 1.

- `ImportCryptoKeyVersion` checks the unwrapped key material against the algorithm, as Cloud KMS does: 32 bytes for `GOOGLE_SYMMETRIC_ENCRYPTION`, 16 or 32 for `AES_128_GCM` / `AES_256_GCM`, and the hash output length for HMAC. The wrong length, or an algorithm the key's purpose cannot use, returns `INVALID_ARGUMENT`; both used to create a version that failed only when used.
- `ImportCryptoKeyVersion` of an asymmetric or otherwise unsupported algorithm returns `UNIMPLEMENTED`; it used to create a version holding the key as unusable symmetric material
- Imported HMAC keys work with `MacSign` and `MacVerify`; they were stored where MAC operations did not look, so every MAC call failed with `FAILED_PRECONDITION`

### Changed

- Requires Go 1.27 (for `crypto/mldsa`); the Docker build image is now `golang:1.27-alpine`
- `cloud.google.com/go/kms` upgraded from v1.27.0 to v1.37.0, which adds `Digest.external_mu`; this also upgrades `google.golang.org/grpc` to v1.84.0
- `CreateImportJob` rejects the quantum-safe import methods (`HPKE_KEM_ML_KEM_768_HKDF_SHA256_AES_256_GCM`, `HPKE_KEM_ML_KEM_1024_HKDF_SHA256_AES_256_GCM`, `HPKE_KEM_XWING_HKDF_SHA256_AES_256_GCM`) with `UNIMPLEMENTED`. The upgraded SDK makes them selectable, and the emulator would otherwise have issued an RSA wrapping key labelled with the HPKE method.
- Creating a key or version whose algorithm its purpose cannot use (an ML-KEM or X-Wing algorithm outside `KEY_ENCAPSULATION`, an ML-DSA or SLH-DSA algorithm outside `ASYMMETRIC_SIGN`, or a `KEY_ENCAPSULATION` key with a non-KEM algorithm) returns `INVALID_ARGUMENT`

## [0.10.2] - 2026-11-03

### Fixed

- REST errors now use the Cloud KMS shape, `{"error": {"code": <HTTP status>, "message": ..., "status": "INVALID_ARGUMENT"}}`, instead of grpc-gateway's `{"code": 3, "message": ...}`, so REST clients written against Google parse them the same way
- `MacVerify` sets `verified_success_integrity` to the value of `success`, as Cloud KMS does; it was always `true`, so a client following Google's integrity guidelines discarded every failed verification as corrupted
- Error messages use Cloud KMS wording that clients match on: `<version> is not enabled, current state is: DISABLED.` (also `DESTROYED` and `DESTROY_SCHEDULED`) and `<key> has incorrect key purpose <purpose>; this operation requires <purpose>.`
- The servers report the release version (for example `GCP KMS Emulator v0.10.2`); they printed a hardcoded `v0.1.0`. Release images take it from the git tag, `go install ...@vX.Y.Z` builds read it from the module version, and local builds print `dev`.

## [0.10.1] - 2026-11-03

### Fixed

- Errors a caller can cause now return the status code Cloud KMS uses instead of `INTERNAL`:
  - `Encrypt` on a key whose primary version is disabled, destroyed or missing returns `FAILED_PRECONDITION`
  - `Decrypt` and `RawDecrypt` with an invalid ciphertext, a truncated ciphertext or the wrong AAD return `INVALID_ARGUMENT` ("Decryption failed: the ciphertext is invalid.")
  - An invalid `page_token` on a List method, an unsupported digest type, an out-of-range `GenerateRandomBytes` length and invalid wrapped key material on `ImportCryptoKeyVersion` return `INVALID_ARGUMENT`
- `GenerateRandomBytes` no longer reports a failure of the random source as `INVALID_ARGUMENT`

### Documentation

- Doc comments on `persistLocked` and `Register` describe what a failed save leaves behind and how `GCP_KMS_DATA_DIR` affects `Register` (thanks @baktun14)
- The README listed asymmetric operations, MAC, raw encryption, key import, `RestoreCryptoKeyVersion` and `GenerateRandomBytes` as not implemented, although all of them are. It now lists every supported method and algorithm, documents CRC32C data integrity and the error codes, and names what remains unimplemented.

## [0.10.0] - 2026-10-14

### Added

- `EC_SIGN_ED25519` asymmetric signing (pure EdDSA over the raw `data` field) via `AsymmetricSign` and `GetPublicKey` (SPKI PEM), over gRPC and REST
  - A `digest`, or a request with neither `data` nor `digest`, is rejected with `INVALID_ARGUMENT`
  - No `data` size limit is enforced; Google does not document one for this algorithm
- Optional on-disk persistence: set `GCP_KMS_DATA_DIR` and the server restores its state from `state.json` in that directory on startup and rewrites it after every change, so key material (and anything encrypted with it) survives restarts. The state file holds plaintext private keys with mode `0600` and is meant for development keys only. Closes #5.
- The Docker image creates `/data`, owned by the non-root `kmsmock` user, as a mount point for `GCP_KMS_DATA_DIR`.

### Fixed

- `AsymmetricSign` now rejects a request that sets both `data` and `digest` with `INVALID_ARGUMENT` for every algorithm (previously the digest was used and the data silently ignored)

## [0.9.0] - 2026-06-10

### Added

- `EC_SIGN_SECP256K1_SHA256` asymmetric signing via `AsymmetricSign` and `GetPublicKey` (SPKI PEM), over gRPC and REST
  - ECDSA signatures over SHA-256 digests (DER/ASN.1), including the raw `data` field (hashed internally)
  - Signatures are normalized to low-S form for Bitcoin/Ethereum compatibility
- Dependency: `github.com/decred/dcrd/dcrec/secp256k1/v4` (the Go standard library does not include secp256k1)

## [0.8.2] - 2026-04-06

### Fixed

- Pin Dockerfile to golang:1.25-alpine (go.mod requires go 1.25; unversioned alpine tag caused build failures)

## [0.8.1] - 2026-04-05

### Changed

- Updated `emulatorauth.NewClient` to v0.4.0 signature (removed `component` parameter)
- Added `git` to Docker builder stage for private module downloads

## [0.8.0] - 2026-04-03

### Added
- Pagination on all 4 List methods: `ListKeyRings`, `ListCryptoKeys`, `ListCryptoKeyVersions`, `ListImportJobs`
  - Supports `page_size` (default 100, max 1000) and `page_token` (integer offset)
  - Results sorted by name for stable iteration
  - Returns `next_page_token` when more results exist

## [0.7.0] - 2026-04-03

### Fixed
- **Encrypt/Decrypt: AAD now passed through to AES-GCM** — `AdditionalAuthenticatedData` was previously ignored; ciphertexts encrypted with AAD can now only be decrypted with the same AAD
- **Encrypt response: returns CryptoKeyVersion name, not CryptoKey name** — the `Name` field in `EncryptResponse` now correctly identifies the version used
- **Decrypt: `UsedPrimary` now computed correctly** — compares decrypted version against the key's current primary version
- **Key purpose validation on all crypto operations** — using a MAC key for encryption, an ASYMMETRIC_DECRYPT key for signing, etc. now returns `FAILED_PRECONDITION`
- **AsymmetricDecrypt: hash selection based on algorithm** — `RSA_DECRYPT_OAEP_*_SHA1/SHA256/SHA512` now uses the correct OAEP hash; previously hardcoded to SHA-256
- **AsymmetricSign: supports `data` field** — callers can now pass raw data and have the emulator hash internally, in addition to pre-hashed digests
- **MacSign/MacVerify: HMAC algorithm dispatch** — HMAC_SHA1, HMAC_SHA224, HMAC_SHA384, HMAC_SHA512 now use the correct hash function; previously hardcoded to SHA-256
- **UpdateCryptoKey: respects `update_mask`** — only fields listed in the mask are updated; requires a non-empty mask
- **UpdateCryptoKeyVersion: validates state transitions** — only ENABLED↔DISABLED transitions permitted; DESTROY_SCHEDULED/DESTROYED versions cannot be updated
- **DestroyCryptoKeyVersion: sets `destroy_time` on response; idempotent for DESTROY_SCHEDULED**
- **CreateCryptoKey: rejects UNSPECIFIED purpose** — previously silently defaulted to ENCRYPT_DECRYPT; now returns `INVALID_ARGUMENT`
- **CreateCryptoKeyVersion: reads algorithm/protection_level from request**
- **ImportCryptoKeyVersion: rejects UNSPECIFIED algorithm**
- **CRC32C input verification** — all crypto operations now verify request CRC32C checksums when provided; returns `INVALID_ARGUMENT` on mismatch
- **ListKeyRings: filters by parent prefix**
- **ProtectionLevel and GenerateTime** populated on all CryptoKeyVersion responses

### Added
- 18 conformance integration tests covering all fixed behaviors
- `findKeyAndVersion` storage helper for purpose-aware crypto dispatch
- `verifyCRC32C` server helper for input integrity checking

## [0.6.0] - 2026-04-03

### Added
- **Full asymmetric crypto**: `AsymmetricSign`, `AsymmetricDecrypt`, `GetPublicKey` with real RSA (2048/3072/4096) and ECDSA (P-256, P-384) key generation and operations
- **MAC operations**: `MacSign`, `MacVerify` using HMAC-SHA256 with constant-time comparison
- **Raw encryption**: `RawEncrypt`, `RawDecrypt` using AES-256-GCM without envelope wrapping
- **Random bytes**: `GenerateRandomBytes` via `crypto/rand` (1–1024 bytes)
- **Import jobs**: `CreateImportJob`, `GetImportJob`, `ListImportJobs`, `ImportCryptoKeyVersion` with RSA-2048 OAEP wrapping key generation and key material unwrapping
- **RestoreCryptoKeyVersion**: Restores `DESTROY_SCHEDULED` versions to `DISABLED` state
- Key material generation at version creation time based on `CryptoKeyVersionAlgorithm`
- 8 new IAM permission mappings for all new operations
- Integration tests for all new operations (asymmetric roundtrip, MAC sign/verify, raw encrypt/decrypt, import lifecycle)

### Changed
- KMS API coverage: **17 → 29 of 30 methods** implemented (97% — only `Decapsulate` KEM stub remains)
- Key versions now generate appropriate crypto material (RSA keypairs, ECDSA keypairs, HMAC keys, AES keys) based on algorithm

## [0.5.0] - 2026-04-03

### Changed
- **REST gateway migrated from hand-rolled HTTP to grpc-gateway v2** — HTTP handlers are now auto-generated from the KMS proto definitions, ensuring full API compatibility with real GCP
- **Refactor**: Replaced `strings.Contains` error matching with typed storage errors (`ErrNotFound`, `ErrAlreadyExists`, `ErrFailedPrecondition`)
- **Refactor**: Added `requireField()` and `storageErr()` helpers, reducing boilerplate in all 17 RPC methods
- Fixed root package declaration (`package main` → `package gcp_kms_emulator`) for library importability

### Added
- `Register()` composition hook for unified `gcp-emulator`
- `NewGatewayHandler()` for mounting KMS REST gateway in unified HTTP server
- `gateway.Handler()` method for embedding in parent HTTP multiplexer
- Env vars and IAM mode in `--help` output for all 3 server binaries
- IAM mode shown in startup banner
- gRPC request logging at debug level
- `/healthz`, `/readyz`, `/health` endpoints on REST gateway
- `jsonErrorHandler` returns clean 400 for malformed JSON bodies
- `buf.gen.yaml` for reproducible grpc-gateway stub generation
- `authz` package documentation

### Fixed
- REST gateway now returns correct HTTP status codes: NotFound→404, AlreadyExists→409, InvalidArgument→400, FailedPrecondition→400 (previously all mapped to 500)
- REST gateway now returns structured GCP-format error responses (`{"code":N,"message":"..."}`)
- Malformed JSON request bodies now return 400 instead of being silently accepted
- `IAM_HOST` → `IAM_EMULATOR_HOST` in README (matches actual env var)
- `Register()` no longer calls `reflection.Register`, preventing fatal duplicate registration when composing multiple emulators

### Removed
- Hand-rolled HTTP gateway (560 lines, replaced by ~80 lines of grpc-gateway wiring)
- `NewGatewayHandler()` for mounting KMS REST gateway in unified HTTP server
- `gateway.Handler()` method for embedding in parent HTTP multiplexer

## [0.3.0] - 2026-01-28

### Changed
- **Component Identification**: Pass "gcp-kms-emulator" to auth client
  - Enables trace analysis tools to identify calling service
  - Authorization traces now show both policy engine and requesting component
- Upgraded to gcp-emulator-auth v0.3.0 (requires component parameter)
- Enhanced README with hermetic seal narrative
  - Explains pre-flight IAM enforcement vs post-hoc observation
  - Clarifies control plane/data plane architecture
  - Positions KMS as data plane in Blackwell ecosystem

## [0.2.0] - 2026-01-26

### Added
- **IAM Integration**: Optional permission checks with GCP IAM Emulator
  - Three authorization modes: `off` (legacy), `permissive` (fail-open), `strict` (fail-closed)
  - Environment variables: `IAM_MODE` and `IAM_HOST`
  - Principal injection via `x-emulator-principal` (gRPC) and `X-Emulator-Principal` (HTTP)
  - Complete permission mapping for all 8 KMS operations
  - Integration with `gcp-emulator-auth` shared library
  - Resource normalization for key rings, crypto keys, and key versions
  - Integration tests covering all three IAM modes
- **Documentation**: IAM Integration section in README
  - Configuration guide
  - Usage examples for all three modes
  - Permission mapping table
  - Mode comparison table

### Changed
- `NewServer()` now returns `(*Server, error)` to handle IAM client initialization errors
- Server struct includes `iamClient` and `iamMode` fields
- All operations check permissions before storage calls (when IAM enabled)
- Backward compatible: IAM disabled by default (`IAM_MODE=off`)

### Fixed
- Go version compatibility in CI (fixed to 1.24)
- golangci-lint configuration issues
- gofmt formatting in storage.go

### Technical Details
- Uses `gcp-emulator-auth v0.1.0`
- Permission checks placed after validation, before storage operations
- Non-breaking change: existing deployments unaffected
- Fail-open vs fail-closed behavior configurable per environment

## [0.1.0] - 2026-01-20

### Added
- Initial release
- Core KMS API implementation:
  - CreateKeyRing
  - GetKeyRing
  - ListKeyRings
  - CreateCryptoKey
  - GetCryptoKey
  - Encrypt
  - Decrypt
  - UpdateCryptoKeyPrimaryVersion
- In-memory storage with thread-safe operations
- gRPC server implementation
- Simple XOR-based encryption (for testing only)
- Docker container support
- Comprehensive documentation (README, API Reference)
- Integration tests with real GCP SDK client
- CI/CD with multi-platform testing

### Features
- Full key lifecycle management
- Crypto key version management
- Primary version rotation
- Resource hierarchy (projects/locations/keyRings/cryptoKeys)
- Automatic key version creation

### Security
- Runs as non-root user in Docker
- No authentication by design (testing-only emulator)
- XOR encryption (not cryptographically secure - for testing only)

[Unreleased]: https://github.com/blackwell-systems/gcp-kms-emulator/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/blackwell-systems/gcp-kms-emulator/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/blackwell-systems/gcp-kms-emulator/compare/v0.10.2...v0.11.0
[0.2.0]: https://github.com/blackwell-systems/gcp-kms-emulator/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/blackwell-systems/gcp-kms-emulator/releases/tag/v0.1.0
