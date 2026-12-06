package storage

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// TestAESKeyUnwrapPad_Vectors checks unwrapping against the RFC 5649 section 6
// vectors (AES-192) and against AES-256 vectors produced by
// `openssl enc -id-aes256-wrap-pad -iv A65959A6`, which reproduces the RFC
// vectors. The plaintexts cover the single-block path, padding, and inputs
// that are an exact multiple of 8 bytes.
func TestAESKeyUnwrapPad_Vectors(t *testing.T) {
	const rfcKEK = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8"
	const kek256 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	tests := []struct {
		name, kek, plain, wrapped string
	}{
		{"RFC 5649 20 bytes", rfcKEK, "c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"RFC 5649 7 bytes", rfcKEK, "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
		{"AES-256 7 bytes", kek256, "466f7250617369", "443b17837bb39348610d19202df8a1f9"},
		{"AES-256 8 bytes", kek256, "0011223344556677", "2bf5af5b28f4cb67cd3e1b1f9ac4049a"},
		{"AES-256 20 bytes", kek256, "c37b7e6492584340bed12207808941155068f738", "29b7fa191c2165684374eee9f74595e2a42bace75c425b3053efa26ffe1bb32f"},
		{"AES-256 32 bytes", kek256, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "5d6719f7341df4045e846b87e04191f70f6fe17114be33b0fd1459923bbd50d07e05dd7246e04715"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := aesKeyUnwrapPad(mustHex(t, tt.kek), mustHex(t, tt.wrapped))
			if err != nil {
				t.Fatalf("aesKeyUnwrapPad: %v", err)
			}
			if want := mustHex(t, tt.plain); !bytes.Equal(got, want) {
				t.Fatalf("plaintext = %x, want %x", got, want)
			}
		})
	}
}

func TestAESKeyUnwrapPad_Rejects(t *testing.T) {
	kek := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	single := mustHex(t, "443b17837bb39348610d19202df8a1f9")
	multi := mustHex(t, "5d6719f7341df4045e846b87e04191f70f6fe17114be33b0fd1459923bbd50d07e05dd7246e04715")

	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 0x01
		return c
	}
	wrongKEK := bytes.Clone(kek)
	wrongKEK[0] ^= 0xff

	tests := []struct {
		name       string
		kek, input []byte
	}{
		{"tampered single block", kek, flip(single, 3)},
		{"tampered multi block", kek, flip(multi, 20)},
		{"wrong KEK", wrongKEK, multi},
		{"truncated", kek, multi[:len(multi)-8]},
		{"not a multiple of 8", kek, multi[:len(multi)-1]},
		{"too short", kek, single[:8]},
		{"empty", kek, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := aesKeyUnwrapPad(tt.kek, tt.input); err == nil {
				t.Fatalf("unwrap succeeded with %x, want an error", got)
			}
		})
	}
}
