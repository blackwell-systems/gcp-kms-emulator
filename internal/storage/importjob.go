package storage

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"sort"
	"time"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
)

// wrappingKeyBits returns the RSA wrapping key size an import method names.
// HPKE methods have no RSA wrapping key and are not supported here.
func wrappingKeyBits(method kmspb.ImportJob_ImportMethod) (int, error) {
	switch method {
	case kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256,
		kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256,
		kmspb.ImportJob_RSA_OAEP_3072_SHA256:
		return 3072, nil
	case kmspb.ImportJob_RSA_OAEP_4096_SHA1_AES_256,
		kmspb.ImportJob_RSA_OAEP_4096_SHA256_AES_256,
		kmspb.ImportJob_RSA_OAEP_4096_SHA256:
		return 4096, nil
	case kmspb.ImportJob_IMPORT_METHOD_UNSPECIFIED:
		return 0, &ErrInvalidArgument{Message: "import_job.import_method is required"}
	default:
		return 0, &ErrInvalidArgument{Message: fmt.Sprintf("import method %s is not supported", method)}
	}
}

// CreateImportJob creates a new import job with an RSA wrapping keypair of the
// size its import method names (3072 or 4096 bits).
func (s *Storage) CreateImportJob(keyringName, importJobID string, importMethod int32, protectionLevel int32) (*StoredImportJob, error) {
	bits, err := wrappingKeyBits(kmspb.ImportJob_ImportMethod(importMethod))
	if err != nil {
		return nil, err
	}

	// Generate the wrapping key before taking the lock: a 4096-bit RSA key can
	// take a second or more, and the lock serializes every storage operation.
	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("failed to generate wrapping key: %w", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	pubPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	}))

	s.mu.Lock()
	defer s.mu.Unlock()

	keyring, exists := s.keyrings[keyringName]
	if !exists {
		return nil, &ErrNotFound{Resource: keyringName}
	}

	name := fmt.Sprintf("%s/importJobs/%s", keyringName, importJobID)

	// Lazy-init the ImportJobs map
	if keyring.ImportJobs == nil {
		keyring.ImportJobs = make(map[string]*StoredImportJob)
	}

	if _, exists := keyring.ImportJobs[name]; exists {
		return nil, &ErrAlreadyExists{Resource: name}
	}

	now := time.Now()
	importJob := &StoredImportJob{
		Name:            name,
		State:           kmspb.ImportJob_ACTIVE,
		ImportMethod:    kmspb.ImportJob_ImportMethod(importMethod),
		ProtectionLevel: kmspb.ProtectionLevel(protectionLevel),
		CreateTime:      now,
		ExpireTime:      now.Add(72 * time.Hour),
		PublicKeyPEM:    pubPEM,
		PrivateKey:      privateKey,
	}

	keyring.ImportJobs[name] = importJob

	if err := s.persistLocked(); err != nil {
		return nil, err
	}

	return importJob, nil
}

// GetImportJob retrieves an import job by its full resource name.
func (s *Storage) GetImportJob(name string) (*StoredImportJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, keyring := range s.keyrings {
		if keyring.ImportJobs != nil {
			if ij, exists := keyring.ImportJobs[name]; exists {
				return ij, nil
			}
		}
	}

	return nil, &ErrNotFound{Resource: name}
}

// ListImportJobs lists all import jobs in a keyring with pagination.
func (s *Storage) ListImportJobs(keyringName string, pageSize int32, pageToken string) ([]*StoredImportJob, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	keyring, exists := s.keyrings[keyringName]
	if !exists {
		return nil, "", &ErrNotFound{Resource: keyringName}
	}

	var all []*StoredImportJob
	for _, ij := range keyring.ImportJobs {
		all = append(all, ij)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	page, next, err := paginatePage(all, pageToken, pageSize)
	return page, next, err
}

// ImportCryptoKeyVersion imports a wrapped key into a new crypto key version.
// The wrappedKey is unwrapped with the import job's private key, in the
// format the job's import method names (see unwrapImportedKey).
func (s *Storage) ImportCryptoKeyVersion(keyName string, algorithm int32, importJobName string, wrappedKey []byte) (*StoredCryptoKeyVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Find the crypto key
	var cryptoKey *StoredCryptoKey
	for _, keyring := range s.keyrings {
		if ck, exists := keyring.CryptoKeys[keyName]; exists {
			cryptoKey = ck
			break
		}
	}
	if cryptoKey == nil {
		return nil, &ErrNotFound{Resource: keyName}
	}

	// Find the import job
	var importJob *StoredImportJob
	for _, keyring := range s.keyrings {
		if keyring.ImportJobs != nil {
			if ij, exists := keyring.ImportJobs[importJobName]; exists {
				importJob = ij
				break
			}
		}
	}
	if importJob == nil {
		return nil, &ErrNotFound{Resource: importJobName}
	}

	// Validate import job is active
	if importJob.State != kmspb.ImportJob_ACTIVE {
		return nil, &ErrFailedPrecondition{Message: fmt.Sprintf("import job %s is not active", importJobName)}
	}

	// Validate algorithm is specified
	if kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm(algorithm) == kmspb.CryptoKeyVersion_CRYPTO_KEY_VERSION_ALGORITHM_UNSPECIFIED {
		return nil, &ErrFailedPrecondition{Message: "algorithm is required"}
	}

	alg := kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm(algorithm)
	spec, err := importedKeySpecFor(alg)
	if err != nil {
		return nil, err
	}
	if cryptoKey.Purpose != spec.purpose {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("algorithm %s cannot be imported into %s, which has purpose %s; it requires purpose %s", alg, keyName, cryptoKey.Purpose, spec.purpose)}
	}

	unwrappedKey, err := unwrapImportedKey(importJob, wrappedKey)
	if err != nil {
		return nil, err
	}
	if len(unwrappedKey) != spec.size {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("imported key material for %s must be %d bytes, got %d", alg, spec.size, len(unwrappedKey))}
	}

	// Create a new version with the unwrapped key
	now := time.Now()
	versionID := cryptoKey.NextVersionID
	versionName := fmt.Sprintf("%s/cryptoKeyVersions/%d", keyName, versionID)

	version := &StoredCryptoKeyVersion{
		Name:       versionName,
		State:      kmspb.CryptoKeyVersion_ENABLED,
		CreateTime: now,
		Algorithm:  alg,
	}
	// MAC operations read HMACKey; encryption operations read SymmetricKey.
	if spec.purpose == kmspb.CryptoKey_MAC {
		version.HMACKey = unwrappedKey
	} else {
		version.SymmetricKey = unwrappedKey
	}

	cryptoKey.Versions[versionName] = version
	cryptoKey.NextVersionID++

	if err := s.persistLocked(); err != nil {
		return nil, err
	}

	return version, nil
}

// importedKeySpec is the key purpose and raw key length an importable
// algorithm requires.
type importedKeySpec struct {
	purpose kmspb.CryptoKey_CryptoKeyPurpose
	size    int
}

// importedKeySpecFor returns what imported key material must look like for
// alg. Cloud KMS requires plain key bytes for symmetric keys: 32 bytes for
// GOOGLE_SYMMETRIC_ENCRYPTION, 16 or 32 for raw AES, and the hash output
// length for HMAC. The emulator stores imported material as a symmetric key,
// so it reports the asymmetric algorithms, which Cloud KMS imports as PKCS #8,
// and any other algorithm it cannot use as unimplemented.
func importedKeySpecFor(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (importedKeySpec, error) {
	switch alg {
	case kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION:
		return importedKeySpec{kmspb.CryptoKey_ENCRYPT_DECRYPT, 32}, nil
	case kmspb.CryptoKeyVersion_AES_128_GCM:
		return importedKeySpec{kmspb.CryptoKey_RAW_ENCRYPT_DECRYPT, 16}, nil
	case kmspb.CryptoKeyVersion_AES_256_GCM:
		return importedKeySpec{kmspb.CryptoKey_RAW_ENCRYPT_DECRYPT, 32}, nil
	case kmspb.CryptoKeyVersion_HMAC_SHA1:
		return importedKeySpec{kmspb.CryptoKey_MAC, 20}, nil
	case kmspb.CryptoKeyVersion_HMAC_SHA224:
		return importedKeySpec{kmspb.CryptoKey_MAC, 28}, nil
	case kmspb.CryptoKeyVersion_HMAC_SHA256:
		return importedKeySpec{kmspb.CryptoKey_MAC, 32}, nil
	case kmspb.CryptoKeyVersion_HMAC_SHA384:
		return importedKeySpec{kmspb.CryptoKey_MAC, 48}, nil
	case kmspb.CryptoKeyVersion_HMAC_SHA512:
		return importedKeySpec{kmspb.CryptoKey_MAC, 64}, nil
	default:
		return importedKeySpec{}, &ErrUnimplemented{Message: fmt.Sprintf("importing %s key material is not supported by the emulator", alg)}
	}
}
