// pqc.go provides the post-quantum algorithms the emulator supports: ML-KEM
// (FIPS 203) and X-Wing key encapsulation through Decapsulate, ML-DSA (FIPS
// 204) and SLH-DSA (FIPS 205) signing through AsymmetricSign, and public key
// export in the NIST PQC and X-Wing formats.
package storage

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// externalMuDigestType is the digestType AsymmetricSign receives for the
// Digest.external_mu field.
const externalMuDigestType = "EXTERNAL_MU"

// externalMuSize is the length of an ML-DSA external message representative
// (mu), which FIPS 204 defines as a 64-byte SHAKE-256 output.
const externalMuSize = 64

// mldsaParameters returns the ML-DSA parameter set for an algorithm, and
// whether the algorithm is an ML-DSA algorithm at all.
func mldsaParameters(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (mldsa.Parameters, bool) {
	switch alg {
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU:
		return mldsa.MLDSA44(), true
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU:
		return mldsa.MLDSA65(), true
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// isMLDSAAlgorithm reports whether alg is one of the ML-DSA signing algorithms.
func isMLDSAAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	_, ok := mldsaParameters(alg)
	return ok
}

// isMLDSAExternalMuAlgorithm reports whether alg is an ML-DSA variant that
// signs an externally computed message representative instead of raw data.
func isMLDSAExternalMuAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	switch alg {
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return true
	default:
		return false
	}
}

// isMLKEMAlgorithm reports whether alg is one of the ML-KEM algorithms.
func isMLKEMAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	return alg == kmspb.CryptoKeyVersion_ML_KEM_768 || alg == kmspb.CryptoKeyVersion_ML_KEM_1024
}

// isKEMAlgorithm reports whether alg is a key encapsulation algorithm the
// emulator supports (ML-KEM or X-Wing).
func isKEMAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	return isMLKEMAlgorithm(alg) || alg == kmspb.CryptoKeyVersion_KEM_XWING
}

// isSLHDSAAlgorithm reports whether alg is an SLH-DSA algorithm the emulator
// supports. Only the pure PQ_SIGN_SLH_DSA_SHA2_128S is: the pre-hash
// PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256 signs a caller-computed SHA-256
// digest, which the SLH-DSA library the emulator uses cannot sign.
func isSLHDSAAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	return alg == kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S
}

// isPQCAlgorithm reports whether alg is a post-quantum algorithm the emulator
// supports. Cloud KMS requires an explicit public_key_format for these.
func isPQCAlgorithm(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	return isMLDSAAlgorithm(alg) || isSLHDSAAlgorithm(alg) || isKEMAlgorithm(alg)
}

// pqcPublicKeyFormat names the public_key_format a PQC algorithm's public key
// is exported in: XWING_RAW_BYTES for X-Wing, NIST_PQC for the others.
func pqcPublicKeyFormat(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) kmspb.PublicKey_PublicKeyFormat {
	if alg == kmspb.CryptoKeyVersion_KEM_XWING {
		return kmspb.PublicKey_XWING_RAW_BYTES
	}
	return kmspb.PublicKey_NIST_PQC
}

// validatePurposeAlgorithm rejects a version algorithm the key's purpose
// cannot use, for the purposes and algorithms added with PQC support:
// KEY_ENCAPSULATION keys need a KEM algorithm (ML-KEM or X-Wing), KEM
// algorithms need a KEY_ENCAPSULATION key, and ML-DSA and SLH-DSA algorithms
// need an ASYMMETRIC_SIGN key. Other combinations are left to the
// operation-time purpose checks.
func validatePurposeAlgorithm(purpose kmspb.CryptoKey_CryptoKeyPurpose, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) error {
	switch {
	case purpose == kmspb.CryptoKey_KEY_ENCAPSULATION && !isKEMAlgorithm(alg):
		return &ErrInvalidArgument{Message: fmt.Sprintf("algorithm %s is not supported for purpose KEY_ENCAPSULATION", alg)}
	case isKEMAlgorithm(alg) && purpose != kmspb.CryptoKey_KEY_ENCAPSULATION:
		return &ErrInvalidArgument{Message: fmt.Sprintf("algorithm %s requires purpose KEY_ENCAPSULATION, not %s", alg, purpose)}
	case (isMLDSAAlgorithm(alg) || isSLHDSAAlgorithm(alg)) && purpose != kmspb.CryptoKey_ASYMMETRIC_SIGN:
		return &ErrInvalidArgument{Message: fmt.Sprintf("algorithm %s requires purpose ASYMMETRIC_SIGN, not %s", alg, purpose)}
	default:
		return nil
	}
}

// generateMLDSAKeyMaterial creates an ML-DSA keypair with a PKCS#8 private key
// DER (holding the 32-byte seed) and a PKIX SPKI public key PEM, the
// encodings RFC 9881 defines for ML-DSA.
func generateMLDSAKeyMaterial(params mldsa.Parameters) (*AsymmetricKeyMaterial, error) {
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", params, err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal %s private key: %w", params, err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("marshal %s public key: %w", params, err)
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	return &AsymmetricKeyMaterial{
		PrivateKeyDER: privDER,
		PublicKeyPEM:  string(pubPEM),
	}, nil
}

// generateMLKEMKeyMaterial creates an ML-KEM decapsulation key. Go has no
// PKCS#8 or SPKI encoding for ML-KEM, and Cloud KMS exports ML-KEM public
// keys only in the NIST PQC format, so PrivateKeyDER holds the 64-byte FIPS
// 203 seed (d || z) rather than DER, and PublicKeyPEM is left empty. The
// public key is derived from the seed when it is exported.
func generateMLKEMKeyMaterial(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (*AsymmetricKeyMaterial, error) {
	var seed []byte
	switch alg {
	case kmspb.CryptoKeyVersion_ML_KEM_768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
		}
		seed = dk.Bytes()
	case kmspb.CryptoKeyVersion_ML_KEM_1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, fmt.Errorf("generate ML-KEM-1024 key: %w", err)
		}
		seed = dk.Bytes()
	default:
		return nil, fmt.Errorf("algorithm %s is not an ML-KEM algorithm", alg)
	}
	return &AsymmetricKeyMaterial{PrivateKeyDER: seed}, nil
}

// generateXWingKeyMaterial creates an X-Wing decapsulation key. PrivateKeyDER
// holds the 32-byte X-Wing seed rather than DER, and PublicKeyPEM is left
// empty: Cloud KMS exports X-Wing public keys only as XWING_RAW_BYTES, and the
// public key is derived from the seed when it is exported.
func generateXWingKeyMaterial() (*AsymmetricKeyMaterial, error) {
	seed, _, err := xwing.GenerateKeyPairPacked(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X-Wing key: %w", err)
	}
	return &AsymmetricKeyMaterial{PrivateKeyDER: seed}, nil
}

// generateSLHDSAKeyMaterial creates an SLH-DSA-SHA2-128s keypair.
// PrivateKeyDER holds the 64-byte FIPS 205 private key encoding (SK.seed,
// SK.prf, PK.seed, PK.root) rather than DER, and PublicKeyPEM is left empty:
// Cloud KMS exports SLH-DSA public keys only in the NIST PQC format.
func generateSLHDSAKeyMaterial() (*AsymmetricKeyMaterial, error) {
	_, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		return nil, fmt.Errorf("generate SLH-DSA-SHA2-128s key: %w", err)
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal SLH-DSA-SHA2-128s private key: %w", err)
	}
	return &AsymmetricKeyMaterial{PrivateKeyDER: privBytes}, nil
}

// loadSLHDSAKey decodes the private key of an SLH-DSA version.
func loadSLHDSAKey(privBytes []byte) (*slhdsa.PrivateKey, error) {
	priv := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
	if err := priv.UnmarshalBinary(privBytes); err != nil {
		return nil, fmt.Errorf("failed to parse SLH-DSA private key: %w", err)
	}
	return &priv, nil
}

// signSLHDSA signs rawData with a pure SLH-DSA version, randomized and with
// an empty context string, as Cloud KMS documents for its pure randomized
// variant. A digest is rejected with INVALID_ARGUMENT, as for ML-DSA.
func signSLHDSA(version *StoredCryptoKeyVersion, digestType string, rawData []byte) ([]byte, error) {
	alg := version.Algorithm
	if digestType != "" {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("%s keys sign raw data; the digest field is not supported, supply data instead", alg)}
	}
	if len(rawData) == 0 {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("%s keys require the data field", alg)}
	}
	priv, err := loadSLHDSAKey(version.AsymmetricKey.PrivateKeyDER)
	if err != nil {
		return nil, err
	}
	return slhdsa.SignRandomized(priv, rand.Reader, slhdsa.NewMessage(rawData), nil)
}

// kemDecapsulationKey is the subset of a decapsulation key API the emulator
// uses, satisfied by both ML-KEM parameter sets and X-Wing.
type kemDecapsulationKey interface {
	Decapsulate(ciphertext []byte) ([]byte, error)
	EncapsulationKeyBytes() []byte
}

type mlkem768Key struct{ *mlkem.DecapsulationKey768 }

func (k mlkem768Key) EncapsulationKeyBytes() []byte { return k.EncapsulationKey().Bytes() }

type mlkem1024Key struct{ *mlkem.DecapsulationKey1024 }

func (k mlkem1024Key) EncapsulationKeyBytes() []byte { return k.EncapsulationKey().Bytes() }

type xwingKey struct{ seed []byte }

// Decapsulate requires a ciphertext of xwing.CiphertextSize bytes, which
// Storage.Decapsulate checks before calling it.
func (k xwingKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	return xwing.Decapsulate(ciphertext, k.seed), nil
}

func (k xwingKey) EncapsulationKeyBytes() []byte {
	_, pub := xwing.DeriveKeyPairPacked(k.seed)
	return pub
}

// loadKEMKey rebuilds the decapsulation key for alg from its stored seed,
// and returns the ciphertext size that algorithm expects.
func loadKEMKey(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, seed []byte) (kemDecapsulationKey, int, error) {
	switch alg {
	case kmspb.CryptoKeyVersion_KEM_XWING:
		if len(seed) != xwing.SeedSize {
			return nil, 0, fmt.Errorf("load X-Wing key: seed is %d bytes, want %d", len(seed), xwing.SeedSize)
		}
		return xwingKey{seed}, xwing.CiphertextSize, nil
	case kmspb.CryptoKeyVersion_ML_KEM_768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, 0, fmt.Errorf("load ML-KEM-768 key: %w", err)
		}
		return mlkem768Key{dk}, mlkem.CiphertextSize768, nil
	case kmspb.CryptoKeyVersion_ML_KEM_1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, 0, fmt.Errorf("load ML-KEM-1024 key: %w", err)
		}
		return mlkem1024Key{dk}, mlkem.CiphertextSize1024, nil
	default:
		return nil, 0, &ErrFailedPrecondition{Message: fmt.Sprintf("algorithm %s does not support decapsulation", alg)}
	}
}

// loadMLDSAKey parses the PKCS#8 private key of an ML-DSA version.
func loadMLDSAKey(privDER []byte) (*mldsa.PrivateKey, error) {
	key, err := x509.ParsePKCS8PrivateKey(privDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	mlKey, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, &ErrFailedPrecondition{Message: "key is not an ML-DSA private key"}
	}
	return mlKey, nil
}

// signMLDSA signs with an ML-DSA version. The pure variants sign rawData
// directly with an empty context string. The external-mu variants sign a
// 64-byte message representative supplied as Digest.external_mu.
//
// Cloud KMS documents that pure variants take data and external-mu variants
// take a digest, but not the error for the other field. The emulator rejects
// the wrong field with INVALID_ARGUMENT, as it does for Ed25519.
func signMLDSA(version *StoredCryptoKeyVersion, digest []byte, digestType string, rawData []byte) ([]byte, error) {
	alg := version.Algorithm
	var message []byte
	var opts crypto.SignerOpts
	if isMLDSAExternalMuAlgorithm(alg) {
		if rawData != nil || digestType != externalMuDigestType {
			return nil, &ErrInvalidArgument{Message: fmt.Sprintf("%s keys sign an external message representative; supply digest.external_mu instead", alg)}
		}
		if len(digest) != externalMuSize {
			return nil, &ErrInvalidArgument{Message: fmt.Sprintf("digest.external_mu must be %d bytes, got %d", externalMuSize, len(digest))}
		}
		message, opts = digest, crypto.MLDSAMu
	} else {
		if digestType != "" {
			return nil, &ErrInvalidArgument{Message: fmt.Sprintf("%s keys sign raw data; the digest field is not supported, supply data instead", alg)}
		}
		if len(rawData) == 0 {
			return nil, &ErrInvalidArgument{Message: fmt.Sprintf("%s keys require the data field", alg)}
		}
		message = rawData
	}

	key, err := loadMLDSAKey(version.AsymmetricKey.PrivateKeyDER)
	if err != nil {
		return nil, err
	}
	// Cloud KMS ML-DSA algorithms are the randomized (hedged) variants.
	return key.Sign(nil, message, opts)
}

// Decapsulate recovers the shared secret from an ML-KEM or X-Wing ciphertext
// using the decapsulation key of the specified version.
func (s *Storage) Decapsulate(versionName string, ciphertext []byte) ([]byte, error) {
	s.rlock()
	defer s.mu.RUnlock()

	cryptoKey, version := s.findKeyAndVersion(versionName)
	if version == nil {
		return nil, &ErrNotFound{Resource: versionName}
	}

	if cryptoKey.Purpose != kmspb.CryptoKey_KEY_ENCAPSULATION {
		return nil, incorrectPurpose(cryptoKey, "KEY_ENCAPSULATION")
	}

	if version.State != kmspb.CryptoKeyVersion_ENABLED {
		return nil, versionNotEnabled(versionName, version.State)
	}

	if version.AsymmetricKey == nil {
		return nil, &ErrFailedPrecondition{Message: fmt.Sprintf("crypto key version has no asymmetric key material: %s", versionName)}
	}

	dk, ciphertextSize, err := loadKEMKey(version.Algorithm, version.AsymmetricKey.PrivateKeyDER)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) != ciphertextSize {
		return nil, &ErrInvalidArgument{Message: fmt.Sprintf("ciphertext for %s must be %d bytes, got %d", version.Algorithm, ciphertextSize, len(ciphertext))}
	}
	// ML-KEM, and so X-Wing, use implicit rejection: a well-sized but
	// tampered ciphertext decapsulates to an unrelated secret rather than
	// failing.
	return dk.Decapsulate(ciphertext)
}

// ExportPublicKey returns the public key of an asymmetric version in an
// explicitly requested format, with the version's algorithm:
//   - NIST_PQC: the FIPS 203/204/205 encoding, for ML-KEM, ML-DSA and SLH-DSA.
//   - XWING_RAW_BYTES: the X-Wing public key encoding, for X-Wing only.
//   - PEM: the SPKI PEM, for classical algorithms and ML-DSA.
//   - DER: the SPKI DER, for classical algorithms and ML-DSA.
//
// Cloud KMS documents PEM and DER as supported for ML-DSA but not other PQC
// algorithms, NIST_PQC as supported only for PQC algorithms, and
// XWING_RAW_BYTES for X-Wing; it does not name the error for an unsupported
// combination, which the emulator reports as INVALID_ARGUMENT.
func (s *Storage) ExportPublicKey(versionName string, format kmspb.PublicKey_PublicKeyFormat) ([]byte, kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, error) {
	s.rlock()
	defer s.mu.RUnlock()

	version, err := s.publicKeyVersion(versionName)
	if err != nil {
		return nil, 0, err
	}
	alg := version.Algorithm

	unsupported := func() error {
		return &ErrInvalidArgument{Message: fmt.Sprintf("public key format %s is not supported for algorithm %s", format, alg)}
	}

	switch format {
	case kmspb.PublicKey_NIST_PQC:
		switch {
		case isMLKEMAlgorithm(alg):
			dk, _, err := loadKEMKey(alg, version.AsymmetricKey.PrivateKeyDER)
			if err != nil {
				return nil, 0, err
			}
			return dk.EncapsulationKeyBytes(), alg, nil
		case isMLDSAAlgorithm(alg):
			key, err := loadMLDSAKey(version.AsymmetricKey.PrivateKeyDER)
			if err != nil {
				return nil, 0, err
			}
			return key.PublicKey().Bytes(), alg, nil
		case isSLHDSAAlgorithm(alg):
			priv, err := loadSLHDSAKey(version.AsymmetricKey.PrivateKeyDER)
			if err != nil {
				return nil, 0, err
			}
			pub, err := priv.PublicKey().MarshalBinary()
			if err != nil {
				return nil, 0, fmt.Errorf("marshal SLH-DSA public key: %w", err)
			}
			return pub, alg, nil
		default:
			return nil, 0, unsupported()
		}

	case kmspb.PublicKey_XWING_RAW_BYTES:
		if alg != kmspb.CryptoKeyVersion_KEM_XWING {
			return nil, 0, unsupported()
		}
		dk, _, err := loadKEMKey(alg, version.AsymmetricKey.PrivateKeyDER)
		if err != nil {
			return nil, 0, err
		}
		return dk.EncapsulationKeyBytes(), alg, nil

	case kmspb.PublicKey_PEM, kmspb.PublicKey_DER:
		if isKEMAlgorithm(alg) || isSLHDSAAlgorithm(alg) {
			return nil, 0, unsupported()
		}
		if format == kmspb.PublicKey_PEM {
			return []byte(version.AsymmetricKey.PublicKeyPEM), alg, nil
		}
		block, _ := pem.Decode([]byte(version.AsymmetricKey.PublicKeyPEM))
		if block == nil {
			return nil, 0, fmt.Errorf("stored public key of %s is not valid PEM", versionName)
		}
		return block.Bytes, alg, nil

	default:
		return nil, 0, unsupported()
	}
}

// publicKeyVersion locates a version whose public key can be read: its key
// must have an asymmetric purpose and the version must hold key material.
// DISABLED versions are allowed. Caller must hold at least s.mu.RLock.
func (s *Storage) publicKeyVersion(versionName string) (*StoredCryptoKeyVersion, error) {
	cryptoKey, version := s.findKeyAndVersion(versionName)
	if version == nil {
		return nil, &ErrNotFound{Resource: versionName}
	}

	switch cryptoKey.Purpose {
	case kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKey_ASYMMETRIC_DECRYPT, kmspb.CryptoKey_KEY_ENCAPSULATION:
	default:
		return nil, incorrectPurpose(cryptoKey, "ASYMMETRIC_SIGN, ASYMMETRIC_DECRYPT or KEY_ENCAPSULATION")
	}

	if version.State == kmspb.CryptoKeyVersion_DESTROYED {
		return nil, versionNotEnabled(versionName, version.State)
	}

	if version.AsymmetricKey == nil {
		return nil, &ErrFailedPrecondition{Message: fmt.Sprintf("crypto key version has no asymmetric key material: %s", versionName)}
	}

	return version, nil
}
