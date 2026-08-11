package keypolicy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// copyCipherLabel is the domain-separation label used to derive the AES-256
// key from the manager secret, so the copy ciphertext can never be confused
// with any other HMAC use of the same secret.
const copyCipherLabel = "keypolicy:copy-key:v1"

// copyCipherPrefix marks SecretCiphertext values as versioned AES-GCM
// payloads: base64(nonce || sealed), where sealed is the GCM ciphertext plus
// its 16-byte authentication tag.
const copyCipherPrefix = "aesgcm1:"

// deriveCopyKey deterministically derives the 32-byte AES-256 copy key from
// the manager secret. The same manager secret always yields the same key, so
// ciphertext survives reloads; a different secret fails GCM authentication
// and CopyKey fails closed.
func deriveCopyKey(secret []byte) []byte {
	return hmacSHA256(secret, []byte(copyCipherLabel))
}

// encryptSecret seals rawKey with AES-256-GCM under the key derived from
// secret. The nonce is random per call and travels with the ciphertext.
func encryptSecret(secret []byte, rawKey string) (string, error) {
	gcm, err := newCopyGCM(secret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("keypolicy: copy nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(rawKey), nil)
	return copyCipherPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// decryptSecret recovers the raw key from a SecretCiphertext. Unrecognized
// formats, malformed payloads, and authentication failures all error; a
// wrong secret is never returned.
func decryptSecret(secret []byte, ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, copyCipherPrefix) {
		return "", fmt.Errorf("%w: unrecognized copy ciphertext", ErrInvalid)
	}
	payload, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(ciphertext, copyCipherPrefix))
	if err != nil {
		return "", fmt.Errorf("%w: malformed copy ciphertext", ErrInvalid)
	}
	gcm, err := newCopyGCM(secret)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(payload) < nonceSize {
		return "", fmt.Errorf("%w: malformed copy ciphertext", ErrInvalid)
	}
	plain, err := gcm.Open(nil, payload[:nonceSize], payload[nonceSize:], nil)
	if err != nil {
		return "", fmt.Errorf("%w: copy ciphertext does not decrypt", ErrInvalid)
	}
	return string(plain), nil
}

func newCopyGCM(secret []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(deriveCopyKey(secret))
	if err != nil {
		return nil, fmt.Errorf("keypolicy: copy cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keypolicy: copy cipher: %w", err)
	}
	return gcm, nil
}

// CopyKey returns the current raw secret for a key when it is recoverable
// from persisted AES-GCM ciphertext, without mutating any state. Keys
// created or reissued through this package always carry ciphertext; legacy
// rows imported before copy support (digest and preview only) report
// available=false so callers can offer a reissue. Deleted or absent keys
// return ErrNotFound; corrupt or tampered ciphertext fails closed with an
// error and never yields a secret.
func (m *Manager) CopyKey(ctx context.Context, id string) (string, Key, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyLocked(id)
	if kp == nil || kp.DeletedAt != nil {
		return "", Key{}, false, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	if kp.SecretCiphertext == "" {
		return "", cloneKey(kp), false, nil
	}
	secret, err := decryptSecret(m.secret, kp.SecretCiphertext)
	if err != nil {
		return "", Key{}, false, err
	}
	if !VerifyKey(m.secret, secret, kp.Digest) {
		return "", Key{}, false, fmt.Errorf("%w: copy ciphertext does not match key digest", ErrInvalid)
	}
	return secret, cloneKey(kp), true, nil
}
