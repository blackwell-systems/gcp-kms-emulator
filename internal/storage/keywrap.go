// keywrap.go unwraps key material sent to ImportCryptoKeyVersion in the
// formats Cloud KMS defines for each RSA import method.
package storage

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
)

// errInvalidWrappedKey is returned for any wrapped key that does not unwrap,
// without saying which layer failed.
var errInvalidWrappedKey = &ErrInvalidArgument{Message: "failed to unwrap key: the wrapped key material is invalid"}

// ephemeralAESKeySize is the size of the AES-256 key that RSA-AES import
// methods wrap with RSA-OAEP.
const ephemeralAESKeySize = 32

// unwrapImportedKey recovers the target key material from wrappedKey using
// the import job's wrapping key, in the format the job's import method names:
//
//   - RSA_OAEP_{3072,4096}_SHA256: the key encrypted directly with RSAES-OAEP
//     (SHA-256, MGF1 with SHA-256, empty label).
//   - RSA_OAEP_{3072,4096}_{SHA1,SHA256}_AES_256: an ephemeral AES-256 key
//     encrypted with RSAES-OAEP (the named hash for both OAEP and MGF1, empty
//     label), followed by the target key wrapped with that AES key using
//     AES-KWP (RFC 5649). This is the PKCS #11 CKM_RSA_AES_KEY_WRAP format.
func unwrapImportedKey(job *StoredImportJob, wrappedKey []byte) ([]byte, error) {
	switch job.ImportMethod {
	case kmspb.ImportJob_RSA_OAEP_3072_SHA256, kmspb.ImportJob_RSA_OAEP_4096_SHA256:
		key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, job.PrivateKey, wrappedKey, nil)
		if err != nil {
			return nil, errInvalidWrappedKey
		}
		return key, nil

	case kmspb.ImportJob_RSA_OAEP_3072_SHA1_AES_256, kmspb.ImportJob_RSA_OAEP_4096_SHA1_AES_256:
		return unwrapRSAAES(job.PrivateKey, sha1.New(), wrappedKey)

	case kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256, kmspb.ImportJob_RSA_OAEP_4096_SHA256_AES_256:
		return unwrapRSAAES(job.PrivateKey, sha256.New(), wrappedKey)

	default:
		return nil, &ErrFailedPrecondition{Message: fmt.Sprintf("import job %s uses import method %s, which the emulator does not support", job.Name, job.ImportMethod)}
	}
}

// unwrapRSAAES unwraps the CKM_RSA_AES_KEY_WRAP format: an RSA-OAEP
// ciphertext of the ephemeral AES key, exactly one modulus long, followed by
// the AES-KWP ciphertext of the target key.
func unwrapRSAAES(priv *rsa.PrivateKey, h hash.Hash, wrappedKey []byte) ([]byte, error) {
	rsaLen := priv.Size()
	if len(wrappedKey) <= rsaLen {
		return nil, errInvalidWrappedKey
	}
	aesKey, err := rsa.DecryptOAEP(h, rand.Reader, priv, wrappedKey[:rsaLen], nil)
	if err != nil || len(aesKey) != ephemeralAESKeySize {
		return nil, errInvalidWrappedKey
	}
	key, err := aesKeyUnwrapPad(aesKey, wrappedKey[rsaLen:])
	if err != nil {
		return nil, errInvalidWrappedKey
	}
	return key, nil
}

// kwpAlternativeIV is the high half of the RFC 5649 alternative initial
// value; the low half carries the message length.
var kwpAlternativeIV = [4]byte{0xA6, 0x59, 0x59, 0xA6}

// aesKeyUnwrapPad implements AES Key Wrap with Padding unwrapping (RFC 5649,
// section 4.2) and returns the unpadded plaintext.
func aesKeyUnwrapPad(kek, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 16 || len(ciphertext)%8 != 0 {
		return nil, fmt.Errorf("AES-KWP ciphertext must be a multiple of 8 bytes and at least 16, got %d", len(ciphertext))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	n := len(ciphertext)/8 - 1
	var a [8]byte
	plain := make([]byte, 8*n)
	if n == 1 {
		// A single 64-bit block is wrapped with one AES block encryption.
		var b [16]byte
		block.Decrypt(b[:], ciphertext)
		copy(a[:], b[:8])
		copy(plain, b[8:])
	} else {
		// RFC 3394 unwrapping (W^-1) with the IV check deferred to RFC 5649.
		copy(a[:], ciphertext[:8])
		copy(plain, ciphertext[8:])
		var b [16]byte
		for j := 5; j >= 0; j-- {
			for i := n; i >= 1; i-- {
				t := uint64(n*j + i)
				binary.BigEndian.PutUint64(b[:8], binary.BigEndian.Uint64(a[:])^t)
				copy(b[8:], plain[(i-1)*8:i*8])
				block.Decrypt(b[:], b[:])
				copy(a[:], b[:8])
				copy(plain[(i-1)*8:i*8], b[8:])
			}
		}
	}

	// Check the alternative initial value: its high half is fixed, and its
	// low half (the message length) must fit the last block with zero padding.
	ivOK := subtle.ConstantTimeCompare(a[:4], kwpAlternativeIV[:])
	mli := int(binary.BigEndian.Uint32(a[4:]))
	if ivOK != 1 || mli <= 8*(n-1) || mli > 8*n {
		return nil, fmt.Errorf("AES-KWP integrity check failed")
	}
	var padding byte
	for _, p := range plain[mli:] {
		padding |= p
	}
	if padding != 0 {
		return nil, fmt.Errorf("AES-KWP integrity check failed")
	}
	return plain[:mli], nil
}
