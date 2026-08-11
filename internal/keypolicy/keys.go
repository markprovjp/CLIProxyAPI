package keypolicy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Key is the persisted policy for one proxy key. The raw key is never
// stored in plaintext; only its keyed digest, a display preview, and (for
// keys created or reissued after AES-GCM copy support) an encrypted
// ciphertext from which the secret can be recovered for the admin copy
// operation are persisted.
type Key struct {
	ID               string            `json:"id"`
	Owner            string            `json:"owner,omitempty"`
	Name             string            `json:"name"`
	Enabled          bool              `json:"enabled"`
	Digest           string            `json:"digest"`
	Preview          string            `json:"preview"`
	SecretCiphertext string            `json:"secret_ciphertext,omitempty"`
	Models           []string          `json:"models,omitempty"`
	ImageLimits      *ImageLimitConfig `json:"image_limits,omitempty"`
	DeletedAt        *time.Time        `json:"deleted_at,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// CreateKeyRequest carries initial policy for a new key. Owner is required
// and identifies who the key is issued to. Tokens, when positive, seed the new
// key with an initial top-up recorded as the first ledger entry. ImageLimits,
// when set, override the global image limits for this key; nil means the key
// has no per-key override.
type CreateKeyRequest struct {
	Owner       string
	Name        string
	Models      []string
	Tokens      int64
	ImageLimits *ImageLimitConfig
}

// KeyPatch carries optional policy changes; nil fields are left unchanged.
// ImageLimits replaces the per-key image limits when non-nil (zero values
// clear them); nil leaves them unchanged.
type KeyPatch struct {
	Owner       *string
	Name        *string
	Enabled     *bool
	Models      []string // set replaces the model allowlist
	ImageLimits *ImageLimitConfig
}

// DigestKey returns the keyed HMAC-SHA256 authentication digest of rawKey.
// The digest remains the only form used to authenticate inbound requests;
// full-copy support stores a separate encrypted ciphertext for admin recovery.
func DigestKey(secret []byte, rawKey string) string {
	return DigestPrefix + hex.EncodeToString(hmacSHA256(secret, []byte(rawKey)))
}

// VerifyKey reports in constant time whether rawKey matches digest under
// secret.
func VerifyKey(secret []byte, rawKey, digest string) bool {
	if !strings.HasPrefix(digest, DigestPrefix) {
		return false
	}
	expected := hmacSHA256(secret, []byte(rawKey))
	got, err := hex.DecodeString(strings.TrimPrefix(digest, DigestPrefix))
	if err != nil {
		return false
	}
	return hmac.Equal(expected, got)
}

// GenerateKey mints a high-entropy proxy key: qrouter_sk_ followed by 216
// bits of randomness, encoded as unpadded URL-safe base64 (exactly 36
// characters).
func GenerateKey() (string, error) {
	b := make([]byte, 27)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("keypolicy: generate key: %w", err)
	}
	return "qrouter_sk_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// PreviewKey returns a short display form of a key: the literal prefix
// (qrouter_sk_ for new keys, cpa_ for legacy ones) plus the first and last
// eight payload characters, never the full secret.
func PreviewKey(rawKey string) string {
	prefix := "qrouter_sk_"
	if !strings.HasPrefix(rawKey, prefix) {
		prefix = "cpa_"
	}
	payload := strings.TrimPrefix(rawKey, prefix)
	if payload == rawKey || len(payload) < 16 {
		return "****"
	}
	return prefix + payload[:8] + "…" + payload[len(payload)-8:]
}

// newID returns a random 128-bit hex identifier.
func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; this fallback
		// only exists to keep the signature error-free.
		return fmt.Sprintf("id%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// GenerateKey mints a fresh secret, persists its digest and recoverable
// AES-GCM ciphertext in one atomic write, and returns the secret to the admin.
// CopyKey can recover the same secret afterwards without changing the key.
func (m *Manager) GenerateKey(ctx context.Context, req CreateKeyRequest) (string, Key, error) {
	secret, err := GenerateKey()
	if err != nil {
		return "", Key{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kp, err := m.addKeyLocked(req, secret)
	if err != nil {
		return "", Key{}, err
	}
	return secret, kp, nil
}

func (m *Manager) addKeyLocked(req CreateKeyRequest, rawKey string) (Key, error) {
	if strings.TrimSpace(req.Owner) == "" {
		return Key{}, fmt.Errorf("%w: owner is required", ErrInvalid)
	}
	if req.Tokens < 0 {
		return Key{}, fmt.Errorf("%w: initial tokens must not be negative", ErrInvalid)
	}
	if req.ImageLimits != nil && (req.ImageLimits.PerMinute < 0 || req.ImageLimits.PerDay < 0) {
		return Key{}, fmt.Errorf("%w: image limits must not be negative", ErrInvalid)
	}
	var (
		rate   Rate
		amount int64
	)
	if req.Tokens > 0 {
		rate = m.currentRateLocked()
		if rate.PerToken <= 0 {
			return Key{}, fmt.Errorf("%w: active rate required for initial token grant", ErrInvalid)
		}
		amount = m.costLocked(req.Tokens)
		if amount <= 0 {
			return Key{}, fmt.Errorf("%w: initial token grant must convert to a positive balance", ErrInvalid)
		}
	}
	ciphertext, err := encryptSecret(m.secret, rawKey)
	if err != nil {
		return Key{}, err
	}
	snapshot := m.snapshotLocked()
	now := time.Now().UTC()
	kp := &Key{
		ID: newID(), Owner: strings.TrimSpace(req.Owner), Name: strings.TrimSpace(req.Name), Enabled: true,
		Digest: DigestKey(m.secret, rawKey), Preview: PreviewKey(rawKey), SecretCiphertext: ciphertext,
		Models:      append([]string(nil), req.Models...),
		ImageLimits: normalizeImageLimits(req.ImageLimits),
		CreatedAt:   now, UpdatedAt: now,
	}
	if kp.ImageLimits != nil {
		kp.ImageLimits.UpdatedAt = now
	}
	m.state.Keys = append(m.state.Keys, kp)
	m.balances[kp.ID] = 0
	if req.Tokens > 0 {
		entry := LedgerEntry{ID: newID(), KeyID: kp.ID, Type: EntryTopUp, Amount: amount, RateVersion: rate.Version, Tokens: req.Tokens, Reason: "initial token grant", Actor: "admin", CreatedAt: now}
		m.state.Ledger = append(m.state.Ledger, entry)
		m.balances[kp.ID] += balanceDelta(entry)
		m.state.Ledger[len(m.state.Ledger)-1].BalanceAfter = m.balances[kp.ID]
	}

	m.state.UpdatedAt = now
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return Key{}, fmt.Errorf("keypolicy: persist key: %w", err)
	}
	return cloneKey(kp), nil
}

// Reissue replaces a key's secret: a freshly minted secret stops the old
// one immediately while the policy is preserved, and the new secret is
// persisted as recoverable ciphertext in the same atomic write as the new
// digest. Callers that cannot CopyKey an old secret offer reissue instead;
// reissue invalidates the old secret.
func (m *Manager) Reissue(ctx context.Context, id string) (string, Key, error) {
	secret, err := GenerateKey()
	if err != nil {
		return "", Key{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyLocked(id)
	if kp == nil || kp.DeletedAt != nil {
		return "", Key{}, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	ciphertext, err := encryptSecret(m.secret, secret)
	if err != nil {
		return "", Key{}, err
	}
	snapshot := m.snapshotLocked()
	kp.Digest = DigestKey(m.secret, secret)
	kp.Preview = PreviewKey(secret)
	kp.SecretCiphertext = ciphertext
	kp.UpdatedAt = time.Now().UTC()
	m.state.UpdatedAt = kp.UpdatedAt
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return "", Key{}, fmt.Errorf("keypolicy: persist reissue: %w", err)
	}
	return secret, cloneKey(kp), nil
}

// PatchKey applies optional policy changes (owner, name, enabled, models,
// per-key image limits). Owner may be updated but never cleared. The whole
// patch is validated up front, so an invalid field rejects the patch before
// any in-memory policy is mutated.
func (m *Manager) PatchKey(ctx context.Context, id string, patch KeyPatch) (Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyLocked(id)
	if kp == nil || kp.DeletedAt != nil {
		return Key{}, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	if patch.Owner != nil && strings.TrimSpace(*patch.Owner) == "" {
		return Key{}, fmt.Errorf("%w: owner must not be empty", ErrInvalid)
	}
	if patch.ImageLimits != nil && (patch.ImageLimits.PerMinute < 0 || patch.ImageLimits.PerDay < 0) {
		return Key{}, fmt.Errorf("%w: image limits must not be negative", ErrInvalid)
	}
	snapshot := m.snapshotLocked()
	if patch.Owner != nil {
		kp.Owner = strings.TrimSpace(*patch.Owner)
	}
	if patch.Name != nil {
		kp.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Enabled != nil {
		kp.Enabled = *patch.Enabled
	}
	if patch.Models != nil {
		kp.Models = append([]string(nil), patch.Models...)
	}
	if patch.ImageLimits != nil {
		kp.ImageLimits = normalizeImageLimits(patch.ImageLimits)
	}
	kp.UpdatedAt = time.Now().UTC()
	if kp.ImageLimits != nil {
		kp.ImageLimits.UpdatedAt = kp.UpdatedAt
	}
	m.state.UpdatedAt = kp.UpdatedAt
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return Key{}, fmt.Errorf("keypolicy: persist key patch: %w", err)
	}
	return cloneKey(kp), nil
}

// DeleteKey soft-deletes a key: it stops authenticating immediately but its
// policy and ledger history remain for audit. Actor and note are reserved for
// audit tooling.
func (m *Manager) DeleteKey(ctx context.Context, id, actor, note string) (Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyLocked(id)
	if kp == nil {
		return Key{}, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	snapshot := m.snapshotLocked()
	if kp.DeletedAt == nil {
		now := time.Now().UTC()
		kp.DeletedAt = &now
		kp.UpdatedAt = now
		m.state.UpdatedAt = now
		if err := m.saveLocked(); err != nil {
			m.restoreLocked(snapshot)
			return Key{}, fmt.Errorf("keypolicy: persist key delete: %w", err)
		}
	}
	return cloneKey(kp), nil
}

// ListKeys returns copies of all key policies, including soft-deleted ones.
func (m *Manager) ListKeys() []Key {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Key, 0, len(m.state.Keys))
	for _, kp := range m.state.Keys {
		out = append(out, cloneKey(kp))
	}
	return out
}

// GetKey returns a copy of one key policy, including soft-deleted ones; it
// never exposes the raw secret.
func (m *Manager) GetKey(id string) (Key, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyLocked(id)
	if kp == nil {
		return Key{}, false
	}
	return cloneKey(kp), true
}

// Authenticate resolves a presented proxy key to its active policy by
// constant-time digest comparison. Deleted keys never authenticate. This is
// the access-provider hook.
func (m *Manager) Authenticate(raw string) (Key, bool) {
	if strings.TrimSpace(raw) == "" {
		return Key{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kp := m.keyByDigestLocked(DigestKey(m.secret, raw))
	if kp == nil || kp.DeletedAt != nil {
		return Key{}, false
	}
	return cloneKey(kp), true
}

// Digest returns the keyed digest for a raw key.
func (m *Manager) Digest(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: empty key", ErrInvalid)
	}
	return DigestKey(m.secret, raw), nil
}

func (m *Manager) keyLocked(id string) *Key {
	for _, kp := range m.state.Keys {
		if kp.ID == id {
			return kp
		}
	}
	return nil
}

// keyActiveLocked finds a key that exists and is not soft-deleted.
func (m *Manager) keyActiveLocked(id string) *Key {
	kp := m.keyLocked(id)
	if kp != nil && kp.DeletedAt == nil {
		return kp
	}
	return nil
}

// keyByDigestLocked finds a key by its stored digest using constant-time
// comparisons so presented keys cannot be probed by timing.
func (m *Manager) keyByDigestLocked(digest string) *Key {
	for _, kp := range m.state.Keys {
		if subtle.ConstantTimeCompare([]byte(kp.Digest), []byte(digest)) == 1 {
			return kp
		}
	}
	return nil
}

func cloneKey(kp *Key) Key {
	c := *kp
	c.Models = append([]string(nil), kp.Models...)
	if kp.ImageLimits != nil {
		limits := *kp.ImageLimits
		c.ImageLimits = &limits
	}
	return c
}
