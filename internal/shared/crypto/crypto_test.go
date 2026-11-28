package crypto

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestHashPasswordUsesArgon2idPHCFormat(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
}

func TestVerifyPasswordAcceptsCorrectPassword(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	ok, err := VerifyPassword("correct horse battery staple", hash)

	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if !ok {
		t.Fatal("expected the correct password to verify")
	}
}

func TestVerifyPasswordRejectsWrongPassword(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	ok, err := VerifyPassword("wrong password", hash)

	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if ok {
		t.Fatal("expected a wrong password to be rejected")
	}
}

func TestHashPasswordProducesUniqueSalts(t *testing.T) {
	first, err := HashPassword("same password")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	second, err := HashPassword("same password")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if first == second {
		t.Fatal("expected different hashes for the same password")
	}
}

func TestVerifyPasswordRejectsMalformedHash(t *testing.T) {
	tests := []struct {
		name string
		hash string
	}{
		{"empty", ""},
		{"not a hash", "plaintext"},
		{"wrong algorithm", "$argon2i$v=19$m=65536,t=1,p=4$c2FsdHNhbHQ$aGFzaA"},
		{"missing parts", "$argon2id$v=19$m=65536,t=1,p=4$c2FsdA"},
		{"bad version", "$argon2id$v=x$m=65536,t=1,p=4$c2FsdHNhbHQ$aGFzaA"},
		{"unsupported version", "$argon2id$v=16$m=65536,t=1,p=4$c2FsdHNhbHQ$aGFzaA"},
		{"bad parameters", "$argon2id$v=19$m=abc$c2FsdHNhbHQ$aGFzaA"},
		{"bad salt encoding", "$argon2id$v=19$m=65536,t=1,p=4$***$aGFzaA"},
		{"bad hash encoding", "$argon2id$v=19$m=65536,t=1,p=4$c2FsdHNhbHQ$***"},
		{"empty salt", "$argon2id$v=19$m=65536,t=1,p=4$$aGFzaA"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, err := VerifyPassword("password", tt.hash)

			if !errors.Is(err, ErrInvalidHash) {
				t.Fatalf("expected ErrInvalidHash, got %v", err)
			}
			if ok {
				t.Fatal("expected a malformed hash never to verify")
			}
		})
	}
}

func TestGenerateRandomTokenAppliesPrefixAndHash(t *testing.T) {
	raw, hash, err := GenerateRandomToken("icfg_pat_", 32)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if !strings.HasPrefix(raw, "icfg_pat_") {
		t.Fatalf("expected prefix on token, got %s", raw)
	}
	if len(hash) != sha256.Size {
		t.Fatalf("expected %d byte hash, got %d", sha256.Size, len(hash))
	}
	if !bytes.Equal(hash, HashToken(raw)) {
		t.Fatal("expected returned hash to match HashToken of the raw token")
	}
}

func TestGenerateRandomTokenEncodedLength(t *testing.T) {
	raw, _, err := GenerateRandomToken("", 32)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if len(raw) != 43 {
		t.Fatalf("expected 43 base64url characters for 32 bytes, got %d", len(raw))
	}
	if strings.ContainsAny(raw, "+/=") {
		t.Fatalf("expected URL-safe unpadded encoding, got %s", raw)
	}
}

func TestGenerateRandomTokenIsUnique(t *testing.T) {
	first, _, err := GenerateRandomToken("", 32)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	second, _, err := GenerateRandomToken("", 32)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if first == second {
		t.Fatal("expected two generated tokens to differ")
	}
}

func TestGenerateRandomTokenRejectsNonPositiveLength(t *testing.T) {
	for _, length := range []int{0, -1} {
		if _, _, err := GenerateRandomToken("icfg_", length); err == nil {
			t.Fatalf("expected an error for byte length %d", length)
		}
	}
}

func TestHashTokenIsDeterministic(t *testing.T) {
	first := HashToken("icfg_pat_example")
	second := HashToken("icfg_pat_example")

	if !bytes.Equal(first, second) {
		t.Fatal("expected identical input to produce identical hashes")
	}
}

func TestHashTokenDiffersForDifferentInput(t *testing.T) {
	if bytes.Equal(HashToken("token-a"), HashToken("token-b")) {
		t.Fatal("expected different inputs to produce different hashes")
	}
}

func TestHashTokenMatchesKnownSHA256Vector(t *testing.T) {
	want := sha256.Sum256([]byte("abc"))

	if !bytes.Equal(HashToken("abc"), want[:]) {
		t.Fatal("expected HashToken to equal the SHA-256 digest")
	}
}

const testEnvelopeKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestNewEnvelopeCipherRejectsInvalidMasterKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"too short", "00112233"},
		{"too long", testEnvelopeKeyHex + "00"},
		{"non-hex", strings.Repeat("g", 64)},
		{"odd length", strings.Repeat("a", 63)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewEnvelopeCipher(tt.key); !errors.Is(err, ErrInvalidMasterKey) {
				t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
			}
		})
	}
}

func TestEnvelopeCipherRoundTrip(t *testing.T) {
	cipher, err := NewEnvelopeCipher(strings.ToUpper(testEnvelopeKeyHex))
	if err != nil {
		t.Fatalf("expected no error creating cipher, got %v", err)
	}

	tests := []struct {
		name      string
		plaintext []byte
	}{
		{"webhook secret", []byte("whsec_live_super_secret_signing_key_12345")},
		{"empty payload", []byte{}},
		{"binary payload", []byte{0x00, 0xff, 0x10, 0x20, 0x7f}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			originalCopy := append([]byte(nil), tt.plaintext...)

			sealed, err := cipher.Encrypt(tt.plaintext)
			if err != nil {
				t.Fatalf("expected no error encrypting, got %v", err)
			}
			if !bytes.Equal(tt.plaintext, originalCopy) {
				t.Fatal("expected Encrypt not to mutate caller plaintext")
			}
			// 12-byte GCM nonce + 16-byte GCM tag + len(plaintext)
			wantLen := 12 + 16 + len(tt.plaintext)
			if len(sealed) != wantLen {
				t.Fatalf("expected sealed length %d, got %d", wantLen, len(sealed))
			}

			opened, err := cipher.Decrypt(sealed)
			if err != nil {
				t.Fatalf("expected no error decrypting, got %v", err)
			}
			if !bytes.Equal(opened, originalCopy) {
				t.Fatalf("expected decrypted %x, got %x", originalCopy, opened)
			}
		})
	}
}

func TestEnvelopeCipherUsesRandomNonces(t *testing.T) {
	cipher, err := NewEnvelopeCipher(testEnvelopeKeyHex)
	if err != nil {
		t.Fatalf("expected no error creating cipher, got %v", err)
	}

	plaintext := []byte("whsec_same_secret")
	first, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt first: %v", err)
	}
	second, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt second: %v", err)
	}

	if bytes.Equal(first, second) {
		t.Fatal("expected repeated encryption of same plaintext to produce distinct ciphertexts")
	}
	if bytes.Equal(first[:12], second[:12]) {
		t.Fatal("expected distinct 12-byte random nonces")
	}
}

func TestEnvelopeCipherRejectsTamperedOrInvalidCiphertext(t *testing.T) {
	cipher, err := NewEnvelopeCipher(testEnvelopeKeyHex)
	if err != nil {
		t.Fatalf("expected no error creating cipher, got %v", err)
	}

	sealed, err := cipher.Encrypt([]byte("whsec_sensitive_value"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	flipByte := func(src []byte, index int) []byte {
		cp := append([]byte(nil), src...)
		cp[index] ^= 0x01
		return cp
	}

	tests := []struct {
		name       string
		ciphertext []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"shorter than nonce", sealed[:11]},
		{"shorter than nonce plus tag", sealed[:27]},
		{"tampered nonce", flipByte(sealed, 0)},
		{"tampered body", flipByte(sealed, 12)},
		{"tampered gcm tag", flipByte(sealed, len(sealed)-1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := cipher.Decrypt(tt.ciphertext); !errors.Is(err, ErrInvalidCiphertext) {
				t.Fatalf("expected ErrInvalidCiphertext, got %v", err)
			}
		})
	}
}

func TestEnvelopeCipherRejectsWrongKey(t *testing.T) {
	encryptor, err := NewEnvelopeCipher(testEnvelopeKeyHex)
	if err != nil {
		t.Fatalf("create encryptor: %v", err)
	}
	wrongKeyHex := "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	decryptor, err := NewEnvelopeCipher(wrongKeyHex)
	if err != nil {
		t.Fatalf("create decryptor: %v", err)
	}

	sealed, err := encryptor.Encrypt([]byte("whsec_secret"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if _, err := decryptor.Decrypt(sealed); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext when decrypting with wrong key, got %v", err)
	}
}

func TestEnvelopeCipherGuardsNilReceiver(t *testing.T) {
	var cipher *EnvelopeCipher

	if _, err := cipher.Encrypt([]byte("abc")); err == nil {
		t.Fatal("expected error when encrypting with nil EnvelopeCipher")
	}
	if _, err := cipher.Decrypt([]byte("abc")); err == nil {
		t.Fatal("expected error when decrypting with nil EnvelopeCipher")
	}
}
