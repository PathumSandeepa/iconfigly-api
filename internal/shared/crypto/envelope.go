package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

const envelopeMasterKeyBytes = 32

var (
	// ErrInvalidMasterKey indicates the hex-encoded AES-256 master key is malformed or wrong length.
	ErrInvalidMasterKey = errors.New("master key must be a 64-character hex string")
	// ErrInvalidCiphertext indicates the encrypted envelope payload is truncated, malformed, or failed authentication.
	ErrInvalidCiphertext = errors.New("invalid or tampered ciphertext")
)

// EnvelopeCipher seals and opens sensitive values (such as webhook signing secrets)
// using AES-256-GCM with a random 12-byte nonce prefixed to the ciphertext.
type EnvelopeCipher struct {
	aead cipher.AEAD
}

// NewEnvelopeCipher decodes a 64-character hex-encoded AES-256 key and initializes an AEAD cipher.
func NewEnvelopeCipher(masterKeyHex string) (*EnvelopeCipher, error) {
	if len(masterKeyHex) != envelopeMasterKeyBytes*2 {
		return nil, ErrInvalidMasterKey
	}

	key, err := hex.DecodeString(masterKeyHex)
	if err != nil || len(key) != envelopeMasterKeyBytes {
		return nil, ErrInvalidMasterKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm aead: %w", err)
	}

	return &EnvelopeCipher{aead: aead}, nil
}

// Encrypt seals plaintext using AES-256-GCM and returns nonce || ciphertext || tag.
func (c *EnvelopeCipher) Encrypt(plaintext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("envelope cipher is not initialized")
	}

	nonceSize := c.aead.NonceSize()
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+c.aead.Overhead())
	nonce := out[:nonceSize]

	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	return c.aead.Seal(out, nonce, plaintext, nil), nil
}

// Decrypt splits the 12-byte nonce prefix, authenticates the GCM tag, and returns the plaintext.
func (c *EnvelopeCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("envelope cipher is not initialized")
	}

	nonceSize := c.aead.NonceSize()
	if len(ciphertext) < nonceSize+c.aead.Overhead() {
		return nil, ErrInvalidCiphertext
	}

	nonce := ciphertext[:nonceSize]
	sealed := ciphertext[nonceSize:]

	plaintext, err := c.aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCiphertext, err)
	}

	return plaintext, nil
}
