# Reference

What the emulator implements, method by method, and where it differs from Cloud KMS. For setup and examples, see the [README](../README.md).

- [Methods](#methods)
- [Algorithms](#algorithms)
- [AsymmetricSign input rules](#asymmetricsign-input-rules)
- [Post-quantum cryptography](#post-quantum-cryptography)
- [Key import](#key-import)
- [Key version states](#key-version-states)
- [Data integrity (CRC32C)](#data-integrity-crc32c)
- [Error codes](#error-codes)
- [IAM permissions](#iam-permissions)
- [Configuration](#configuration)
- [Not yet implemented](#not-yet-implemented)

## Methods

29 of the 35 Cloud KMS v1 methods are implemented, over both gRPC and REST.

| Area | Methods |
|------|---------|
| Key rings | `CreateKeyRing`, `GetKeyRing`, `ListKeyRings` |
| Keys | `CreateCryptoKey`, `GetCryptoKey`, `ListCryptoKeys`, `UpdateCryptoKey`, `UpdateCryptoKeyPrimaryVersion` |
| Key versions | `CreateCryptoKeyVersion`, `GetCryptoKeyVersion`, `ListCryptoKeyVersions`, `UpdateCryptoKeyVersion`, `DestroyCryptoKeyVersion`, `RestoreCryptoKeyVersion` |
| Symmetric | `Encrypt`, `Decrypt`, `RawEncrypt`, `RawDecrypt` |
| Asymmetric | `AsymmetricSign`, `AsymmetricDecrypt`, `GetPublicKey`, `Decapsulate` |
| MAC | `MacSign`, `MacVerify` |
| Import | `CreateImportJob`, `GetImportJob`, `ListImportJobs`, `ImportCryptoKeyVersion` |
| Other | `GenerateRandomBytes` |

List methods support `page_size` and `page_token`. Every key is created with protection level `SOFTWARE`.

## Algorithms

Cryptography uses the Go standard library, plus `github.com/decred/dcrd/dcrec/secp256k1` for secp256k1 and `github.com/cloudflare/circl` for SLH-DSA and X-Wing.

| Purpose | Methods | Algorithms |
|---------|---------|------------|
| `ENCRYPT_DECRYPT` | `Encrypt`, `Decrypt` | `GOOGLE_SYMMETRIC_ENCRYPTION` (AES-256-GCM, with additional authenticated data) |
| `RAW_ENCRYPT_DECRYPT` | `RawEncrypt`, `RawDecrypt` | `AES_128_GCM`, `AES_256_GCM` |
| `ASYMMETRIC_SIGN` | `AsymmetricSign`, `GetPublicKey` | `RSA_SIGN_PKCS1_2048_SHA256`, `RSA_SIGN_PKCS1_3072_SHA256`, `RSA_SIGN_PKCS1_4096_SHA256`, `RSA_SIGN_PKCS1_4096_SHA512`, `EC_SIGN_P256_SHA256`, `EC_SIGN_P384_SHA384`, `EC_SIGN_SECP256K1_SHA256`, `EC_SIGN_ED25519`, `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65`, `PQ_SIGN_ML_DSA_87`, their `_EXTERNAL_MU` variants, `PQ_SIGN_SLH_DSA_SHA2_128S` |
| `ASYMMETRIC_DECRYPT` | `AsymmetricDecrypt`, `GetPublicKey` | `RSA_DECRYPT_OAEP_2048_SHA256`, `RSA_DECRYPT_OAEP_3072_SHA256`, `RSA_DECRYPT_OAEP_4096_SHA256`, `RSA_DECRYPT_OAEP_4096_SHA512`, and the `_SHA1` variants |
| `KEY_ENCAPSULATION` | `Decapsulate`, `GetPublicKey` | `ML_KEM_768`, `ML_KEM_1024`, `KEM_XWING` |
| `MAC` | `MacSign`, `MacVerify` | `HMAC_SHA1`, `HMAC_SHA224`, `HMAC_SHA256`, `HMAC_SHA384`, `HMAC_SHA512` (constant-time verification) |
| (none) | `GenerateRandomBytes` | 1 to 1024 bytes |

Using a key for an operation its purpose does not allow returns `FAILED_PRECONDITION`. Creating a key or version whose algorithm the purpose cannot use returns `INVALID_ARGUMENT` for the KEM and PQC algorithms (see [Post-quantum cryptography](#post-quantum-cryptography)).

## AsymmetricSign input rules

| Algorithms | Input |
|------------|-------|
| RSA, ECDSA P-256/P-384, secp256k1 | A `digest` matching the algorithm's hash, or raw `data`, which the emulator hashes |
| `EC_SIGN_ED25519`, `PQ_SIGN_ML_DSA_{44,65,87}`, `PQ_SIGN_SLH_DSA_SHA2_128S` | Raw `data` only; a `digest` returns `INVALID_ARGUMENT` |
| `PQ_SIGN_ML_DSA_{44,65,87}_EXTERNAL_MU` | `digest.external_mu` only (64 bytes); `data` or a SHA-2 digest returns `INVALID_ARGUMENT` |

For every algorithm, setting both `data` and `digest` returns `INVALID_ARGUMENT`. Google does not document a maximum `data` size for the algorithms that sign raw data, so the emulator does not enforce one. secp256k1 signatures are normalized to low-S form for Bitcoin and Ethereum compatibility.

## Post-quantum cryptography

| Cloud KMS algorithm | Purpose | Public key format | Emulator |
|---|---|---|---|
| `ML_KEM_768`, `ML_KEM_1024` (FIPS 203) | `KEY_ENCAPSULATION` | `NIST_PQC` | Supported |
| `KEM_XWING` (X25519 + ML-KEM-768) | `KEY_ENCAPSULATION` | `XWING_RAW_BYTES` | Supported |
| `PQ_SIGN_ML_DSA_44/65/87` (FIPS 204) | `ASYMMETRIC_SIGN` | `NIST_PQC`, `PEM`, `DER` | Supported |
| `PQ_SIGN_ML_DSA_{44,65,87}_EXTERNAL_MU` | `ASYMMETRIC_SIGN` | `NIST_PQC`, `PEM`, `DER` | Supported |
| `PQ_SIGN_SLH_DSA_SHA2_128S` (FIPS 205) | `ASYMMETRIC_SIGN` | `NIST_PQC` | Supported |
| `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256` | `ASYMMETRIC_SIGN` | `NIST_PQC` | Not supported (unsupported algorithm) |

Cloud KMS lists its key encapsulation algorithms as Preview; check the [release notes](https://docs.cloud.google.com/kms/docs/release-notes) for the current launch stage.

- **Key encapsulation**: fetch the public key with `GetPublicKey`, encapsulate on the client, and recover the shared secret with `Decapsulate`. A ciphertext of the wrong length returns `INVALID_ARGUMENT`; a tampered ciphertext of the right length decapsulates to an unrelated secret (implicit rejection), as ML-KEM specifies.
  - ML-KEM: Go's `crypto/mlkem` can encapsulate.
  - X-Wing ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)): Go's `crypto/hpke` (`MLKEM768X25519`) and `cloudflare/circl` (`kem/xwing`) interoperate with the emulator.
- **ML-DSA and SLH-DSA signing** use an empty context string and the randomized (hedged) variants. ML-DSA external-mu signs a 64-byte message representative the caller computes; the result is an ordinary ML-DSA signature of the original message. SLH-DSA-SHA2-128s signatures are 7,856 bytes, and signing takes a fraction of a second.
- **Public key formats**: PQC keys require `public_key_format`; leaving it unset returns `INVALID_ARGUMENT`. Any explicit format returns the key in `public_key.data`, with `pem` empty. Classical keys accept `PEM` and `DER`, return `pem` when the format is unset, and reject `NIST_PQC` and `XWING_RAW_BYTES`.
- **Purpose rules**: ML-KEM and X-Wing need `KEY_ENCAPSULATION`, ML-DSA and SLH-DSA need `ASYMMETRIC_SIGN`, and `KEY_ENCAPSULATION` keys need a KEM algorithm. Other combinations return `INVALID_ARGUMENT` when the key or version is created.
- **Assumed status codes**: Google does not document the codes for several of these rejections (an unset or unsupported format, the wrong input field, a purpose mismatch). The emulator uses `INVALID_ARGUMENT` for all of them.
- **Storage**: ML-DSA keys are stored as PKCS #8 and SPKI. ML-KEM, X-Wing and SLH-DSA keys are stored as their raw seed or private key encoding.

## Key import

`CreateImportJob` supports the six RSA import methods. Each job's wrapping key is the size its method names (3072 or 4096 bits). `import_method` is required.

The wrapped key must use the method's [Cloud KMS format](https://docs.cloud.google.com/kms/docs/key-wrapping):

| Import method | Wrapped key format |
|---------------|--------------------|
| `RSA_OAEP_{3072,4096}_{SHA1,SHA256}_AES_256` | A fresh 32-byte AES key encrypted with RSA-OAEP (the named hash for both OAEP and MGF1, empty label), followed by the target key wrapped with that AES key using AES-KWP (RFC 5649). This is what gcloud, Tink and PKCS #11 `CKM_RSA_AES_KEY_WRAP` produce. |
| `RSA_OAEP_{3072,4096}_SHA256` | The target key encrypted directly with RSA-OAEP SHA-256 (empty label) |

A wrapped key that does not unwrap returns `INVALID_ARGUMENT` ("failed to unwrap key: the wrapped key material is invalid").

The key material must be plain bytes of the length the algorithm requires, imported into a key with the matching purpose:

| Algorithm | Key purpose | Key length |
|-----------|-------------|------------|
| `GOOGLE_SYMMETRIC_ENCRYPTION` | `ENCRYPT_DECRYPT` | 32 bytes |
| `AES_128_GCM`, `AES_256_GCM` | `RAW_ENCRYPT_DECRYPT` | 16 or 32 bytes |
| `HMAC_SHA1`, `HMAC_SHA224`, `HMAC_SHA256`, `HMAC_SHA384`, `HMAC_SHA512` | `MAC` | 20, 28, 32, 48 or 64 bytes |

The wrong length, or an algorithm the key's purpose cannot use, returns `INVALID_ARGUMENT`. Asymmetric keys (PKCS #8) and other algorithms return `UNIMPLEMENTED`, as do the quantum-safe `HPKE_KEM_*` import methods.

## Key version states

```
ENABLED <-> DISABLED
   |           |
   +-----+-----+
         v
 DESTROY_SCHEDULED --(restore)--> DISABLED
         |
         v  (destroy time passes)
     DESTROYED
```

- New versions, created or imported, start `ENABLED`.
- Only `ENABLED` versions can encrypt, decrypt, sign or decapsulate. `DISABLED` versions still serve their public key.
- `DestroyCryptoKeyVersion` moves a version to `DESTROY_SCHEDULED`, with a destroy time set by the key's `destroy_scheduled_duration`.
- When the destroy time passes, the version becomes `DESTROYED`: its key material is discarded and `destroy_event_time` is set. This happens the next time the emulator is used, including after a restart with `GCP_KMS_DATA_DIR`.
- `RestoreCryptoKeyVersion` returns a scheduled version to `DISABLED` and clears its destroy time. A `DESTROYED` version cannot be restored.
- A key's `destroy_scheduled_duration` is set at creation: 30 days by default, between 24 hours and 120 days (from zero for `import_only` keys). It cannot be changed afterwards; updating it returns `INVALID_ARGUMENT`.
- `Encrypt` uses the key's primary version; `Decrypt` tries each enabled version until one decrypts the ciphertext.

## Data integrity (CRC32C)

Every cryptographic method follows Google's [data integrity guidelines](https://cloud.google.com/kms/docs/data-integrity-guidelines):

- Request checksums (`plaintext_crc32c`, `ciphertext_crc32c`, `additional_authenticated_data_crc32c`, `digest_crc32c`, `data_crc32c`, `mac_crc32c`, and the raw-operation fields) are verified; a mismatch returns `INVALID_ARGUMENT`.
- Responses carry CRC32C checksums of their outputs (`ciphertext_crc32c`, `plaintext_crc32c`, `signature_crc32c`, `mac_crc32c`, `pem_crc32c`, `shared_secret_crc32c`, `public_key.crc32c_checksum`, and others) and set the `verified_*_crc32c` flag for each request checksum that was checked. `MacVerify` sets `verified_success_integrity`.

## Error codes

Errors a caller can cause return the status code Cloud KMS uses, so a client can tell a bad request from a fault:

| Code | When |
|------|------|
| `NOT_FOUND`, `ALREADY_EXISTS` | Missing or duplicate resources |
| `FAILED_PRECONDITION` | A version that is not enabled, a key with no enabled primary version, or the wrong key purpose |
| `INVALID_ARGUMENT` | An invalid ciphertext or AAD, a CRC32C mismatch, an invalid page token, an out-of-range length, a `public_key_format` the algorithm does not support, invalid import key material, or an algorithm the key's purpose cannot use |
| `UNIMPLEMENTED` | Methods, import methods and imported algorithms the emulator does not implement |
| `PERMISSION_DENIED` | IAM enforcement denied the request |
| `UNAVAILABLE` | The IAM emulator is unreachable in strict mode |
| `INTERNAL` | Faults inside the emulator, including an IAM check that fails for another reason |

Messages use the Cloud KMS wording clients match on, such as `<version> is not enabled, current state is: DISABLED.` and `<key> has incorrect key purpose <purpose>; this operation requires <purpose>.` REST errors use the Cloud KMS shape: `{"error": {"code": <HTTP status>, "message": ..., "status": "INVALID_ARGUMENT"}}`.

## IAM permissions

With IAM enforcement on, each method checks the permission its Cloud KMS reference page names, on the resource below:

| Method | Permission | Checked on |
|--------|-----------|------------|
| `CreateKeyRing`, `ListKeyRings` | `cloudkms.keyRings.create`, `cloudkms.keyRings.list` | Location |
| `GetKeyRing` | `cloudkms.keyRings.get` | Key ring |
| `CreateCryptoKey`, `ListCryptoKeys` | `cloudkms.cryptoKeys.create`, `cloudkms.cryptoKeys.list` | Key ring |
| `GetCryptoKey` | `cloudkms.cryptoKeys.get` | Key |
| `UpdateCryptoKey`, `UpdateCryptoKeyPrimaryVersion` | `cloudkms.cryptoKeys.update` | Key |
| `Encrypt` | `cloudkms.cryptoKeyVersions.useToEncrypt` | Key |
| `Decrypt` | `cloudkms.cryptoKeyVersions.useToDecrypt` | Key |
| `CreateCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.create` | Key |
| `ListCryptoKeyVersions` | `cloudkms.cryptoKeyVersions.list` | Key |
| `GetCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.get` | Version |
| `UpdateCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.update` | Version |
| `DestroyCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.destroy` | Version |
| `RestoreCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.restore` | Version |
| `GetPublicKey` | `cloudkms.cryptoKeyVersions.viewPublicKey` | Version |
| `AsymmetricSign`, `MacSign` | `cloudkms.cryptoKeyVersions.useToSign` | Version |
| `MacVerify` | `cloudkms.cryptoKeyVersions.useToVerify` | Version |
| `AsymmetricDecrypt`, `RawDecrypt` | `cloudkms.cryptoKeyVersions.useToDecrypt` | Version |
| `RawEncrypt` | `cloudkms.cryptoKeyVersions.useToEncrypt` | Version |
| `Decapsulate` | `cloudkms.cryptoKeyVersions.useToDecapsulate` | Version |
| `CreateImportJob`, `ListImportJobs` | `cloudkms.importJobs.create`, `cloudkms.importJobs.list` | Key ring |
| `GetImportJob` | `cloudkms.importJobs.get` | Import job |
| `ImportCryptoKeyVersion` | `cloudkms.cryptoKeyVersions.create`, and `cloudkms.importJobs.useToImport` | Key, and the import job |
| `GenerateRandomBytes` | `cloudkms.locations.generateRandomBytes` | Location |

The IAM emulator resolves a permission on a resource from the policies on it and its ancestors, so a binding on the project covers every key under it. Its built-in Cloud KMS roles (gcp-iam-emulator v0.11.0 or later) match Google's definitions for these permissions. `GenerateRandomBytes` names no permission on its reference page; the emulator checks the one Google's roles grant for it.

## Configuration

| Variable | Flag | Default | Meaning |
|----------|------|---------|---------|
| `GCP_KMS_PORT` | `--port` | `9090` | gRPC port (`server`) |
| `GCP_KMS_GRPC_PORT` | `--grpc-port` | `9090` | gRPC port (`server-rest`, `server-dual`) |
| `GCP_KMS_HTTP_PORT` | `--http-port` | `8080` | REST port (`server-rest`, `server-dual`) |
| `GCP_KMS_LOG_LEVEL` | `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| `GCP_KMS_DATA_DIR` | | unset | Directory to persist state in; unset keeps state in memory |
| `IAM_MODE` | | `off` | `off`, `permissive` or `strict` |
| `IAM_EMULATOR_HOST` | | `localhost:8080` | IAM emulator gRPC address |
| `IAM_TRACE` | | `false` | Log each IAM decision when `true` |

## Not yet implemented

- `DeleteCryptoKey`, `DeleteCryptoKeyVersion`, `GetRetiredResource`, `ListRetiredResources`, `ImportTrustedKeyWrappedCryptoKeyVersion`, `ExportTrustedKeyWrappedCryptoKeyVersion`
- RSA-PSS and raw PKCS #1 signing algorithms
- Pre-hash SLH-DSA (`PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`): it signs a caller-computed SHA-256 digest, which the SLH-DSA library the emulator uses (`cloudflare/circl`) cannot sign
- The quantum-safe `HPKE_KEM_*` key import methods
- Importing asymmetric key material
- `HSM` and `EXTERNAL` protection levels: every key is `SOFTWARE`
