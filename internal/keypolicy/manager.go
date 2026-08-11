// Package keypolicy implements the proxy-key wallet: keyed HMAC digests for
// proxy keys, an append-only ledger with derived balances, versioned exchange
// rates, inbound policy evaluation, and idempotent usage settlement.
//
// Raw proxy keys and wallet secrets are never persisted or logged: only
// keyed digests and previews are stored, and every mutation is written
// atomically with a checksum so corruption fails closed.
package keypolicy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// StateVersion is the current on-disk state format version.
const StateVersion = 1

// DigestPrefix marks key digests produced by this package.
const DigestPrefix = "hmac256:"

// MaxImageRequestCount bounds a single wallet-authenticated image request.
const MaxImageRequestCount int64 = 64

// SecretEnvName and SecretEnvNameLower are the environment variables that
// supply the keyed-HMAC server secret; when both are absent a 32-byte secret
// file is created beside the state file.
const (
	SecretEnvName      = "KEY_POLICY_SECRET"
	SecretEnvNameLower = "key_policy_secret"
)

var (
	// ErrNotFound is returned when a key, ledger entry, or request is absent.
	ErrNotFound = errors.New("keypolicy: not found")
	// ErrInsufficientBalance is returned when a debit exceeds available credits.
	ErrInsufficientBalance = errors.New("keypolicy: insufficient balance")
	// ErrInvalid is returned for invalid amounts, rates, kinds, or statuses.
	ErrInvalid = errors.New("keypolicy: invalid value")
	// ErrDisabled is returned when a paused key is used on the inbound path.
	ErrDisabled = errors.New("keypolicy: key disabled")
)

// Option configures a Manager.
type Option func(*Manager)

// WithSecret overrides secret resolution (env vars and the secret sidecar
// file) with an explicit server secret. The secret is never persisted.
func WithSecret(secret []byte) Option {
	return func(m *Manager) { m.secret = append([]byte(nil), secret...) }
}

// State is the full wallet state: key policies, the append-only ledger,
// versioned exchange rates, and global image safety counters.
type State struct {
	Version       int                   `json:"version"`
	Keys          []*Key                `json:"keys"`
	Ledger        []LedgerEntry         `json:"ledger"`
	Rates         []Rate                `json:"rates"`
	ImageLimits   ImageLimitConfig      `json:"image_limits"`
	ImageUsage    ImageUsage            `json:"image_usage"`
	KeyImageUsage map[string]ImageUsage `json:"key_image_usage,omitempty"`
	UpdatedAt     time.Time             `json:"updated_at"`
}

// ImageLimitConfig stores global image safety limits for authenticated traffic.
type ImageLimitConfig struct {
	PerMinute int       `json:"per_minute"`
	PerDay    int       `json:"per_day"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ImageUsage stores the persisted daily image counter.
type ImageUsage struct {
	Day       string    `json:"day"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
}

// GetImageLimits returns the persisted global image safety limits.
func (m *Manager) GetImageLimits() ImageLimitConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.ImageLimits
}

// SetImageLimits updates the persisted global image safety limits.
func (m *Manager) SetImageLimits(ctx context.Context, limits ImageLimitConfig) (ImageLimitConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limits.PerMinute < 0 || limits.PerDay < 0 {
		return ImageLimitConfig{}, fmt.Errorf("%w: image limits must not be negative", ErrInvalid)
	}
	snapshot := m.snapshotLocked()
	limits.UpdatedAt = time.Now().UTC()
	m.state.ImageLimits = limits
	m.state.UpdatedAt = limits.UpdatedAt
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return ImageLimitConfig{}, fmt.Errorf("keypolicy: persist image limits: %w", err)
	}
	return m.state.ImageLimits, nil
}

// normalizeImageLimits returns a copy of per-key image limits with zero
// values cleared to nil, so a nil pointer is the single representation of
// "no per-key override".
func normalizeImageLimits(l *ImageLimitConfig) *ImageLimitConfig {
	if l == nil || (l.PerMinute <= 0 && l.PerDay <= 0) {
		return nil
	}
	copy := *l
	return &copy
}

// ReserveImage records one authenticated image attempt and enforces global
// image limits first, then the key's per-key limits when the key has any.
func (m *Manager) ReserveImage(ctx context.Context, keyID string) Decision {
	return m.ReserveImages(ctx, keyID, 1)
}

// ReserveImages records count authenticated image attempts and enforces global
// image limits first, then the key's per-key limits when the key has any.
func (m *Manager) ReserveImages(ctx context.Context, keyID string, count int64) Decision {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reserveImagesLocked(strings.TrimSpace(keyID), count)
}

// ReserveImagesForRequest records image attempts and attaches the count to the
// request's token reservation so failed settlement can refund it exactly once.
func (m *Manager) ReserveImagesForRequest(ctx context.Context, keyID, requestID string, count int64) Decision {
	m.mu.Lock()
	defer m.mu.Unlock()
	keyID = strings.TrimSpace(keyID)
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return Decision{StatusCode: http.StatusBadRequest, Code: CodeImageLimit, Message: "request id is required", KeyID: keyID}
	}
	reservationID := reservationKey(keyID, requestID)
	res, ok := m.reservations[reservationID]
	if !ok {
		return Decision{StatusCode: http.StatusInternalServerError, Code: CodeImageLimit, Message: "token reservation is missing", KeyID: keyID}
	}
	dec := m.reserveImagesLocked(keyID, count)
	if !dec.Allowed {
		return dec
	}
	res.ImagePreflightCount = clampImageUsageCount(count)
	m.reservations[reservationID] = res
	return dec
}

// ReleaseImages refunds previously reserved daily image counters after a
// request fails before successful upstream settlement. Sliding per-minute
// windows are intentionally left alone because they are anonymous and not
// request-addressable.
func (m *Manager) ReleaseImages(ctx context.Context, keyID string, count int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snapshot := m.snapshotLocked()
	now := time.Now().UTC()
	m.releaseImageUsageLocked(strings.TrimSpace(keyID), count, now)
	m.state.UpdatedAt = now
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return fmt.Errorf("keypolicy: persist image release: %w", err)
	}
	return nil
}

func (m *Manager) reserveImageLocked(keyID string) Decision {
	return m.reserveImagesLocked(keyID, 1)
}

func (m *Manager) reserveImagesLocked(keyID string, count int64) Decision {
	if count <= 0 {
		count = 1
	}
	if count > MaxImageRequestCount {
		return Decision{StatusCode: 429, Code: CodeImageLimit, Message: "image request count exceeds safety limit", KeyID: keyID}
	}
	countInt := int(count)
	now := time.Now().UTC()
	limits := m.state.ImageLimits
	var keyLimits *ImageLimitConfig
	if keyID != "" {
		if kp := m.keyLocked(keyID); kp != nil {
			keyLimits = normalizeImageLimits(kp.ImageLimits)
		}
	}
	if (limits.PerMinute <= 0 && limits.PerDay <= 0) && keyLimits == nil {
		return Decision{Allowed: true, StatusCode: 200, Code: CodeOK, KeyID: keyID}
	}
	snapshot := m.snapshotLocked()
	today := now.Format("2006-01-02")
	if limits.PerMinute > 0 {
		if imageLimitExceeded(m.windowCountLocked("image:global"), countInt, limits.PerMinute) {
			return Decision{StatusCode: 429, Code: CodeImageLimit, Message: "global image limit reached", KeyID: keyID}
		}
	}
	if limits.PerDay > 0 {
		if m.state.ImageUsage.Day != today {
			m.state.ImageUsage.Day = today
			m.state.ImageUsage.Count = 0
		}
		if imageLimitExceeded(m.state.ImageUsage.Count, countInt, limits.PerDay) {
			return Decision{StatusCode: 429, Code: CodeImageLimit, Message: "global image limit reached", KeyID: keyID}
		}
	}
	if keyLimits != nil {
		if keyLimits.PerMinute > 0 && imageLimitExceeded(m.windowCountLocked("image:key:"+keyID), countInt, keyLimits.PerMinute) {
			return Decision{StatusCode: 429, Code: CodeImageLimit, Message: "per-key image limit reached", KeyID: keyID}
		}
		keyUsage := m.state.KeyImageUsage[keyID]
		if keyUsage.Day != today {
			keyUsage.Day = today
			keyUsage.Count = 0
		}
		if keyLimits.PerDay > 0 && imageLimitExceeded(keyUsage.Count, countInt, keyLimits.PerDay) {
			return Decision{StatusCode: 429, Code: CodeImageLimit, Message: "per-key image limit reached", KeyID: keyID}
		}
	}
	m.recordImageUsageLocked(keyID, count, now)
	m.state.UpdatedAt = now
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return Decision{StatusCode: 500, Code: CodeImageLimit, Message: "failed to persist image safety limit state", KeyID: keyID}
	}
	return Decision{Allowed: true, StatusCode: 200, Code: CodeOK, KeyID: keyID}
}

func clampImageUsageCount(count int64) int64 {
	if count <= 0 {
		return 0
	}
	if count > MaxImageRequestCount {
		return MaxImageRequestCount
	}
	return count
}

func imageLimitExceeded(current, delta, limit int) bool {
	if limit <= 0 || delta <= 0 {
		return false
	}
	if current >= limit {
		return true
	}
	return delta > limit-current
}

func addSaturatingInt(current, delta int) int {
	if delta <= 0 {
		return current
	}
	if current < 0 {
		current = 0
	}
	if current > math.MaxInt-delta {
		return math.MaxInt
	}
	return current + delta
}

func subtractFloorInt(current, delta int) int {
	if delta <= 0 {
		return current
	}
	if current <= delta {
		return 0
	}
	return current - delta
}

func (m *Manager) recordImageUsageLocked(keyID string, count int64, now time.Time) {
	count = clampImageUsageCount(count)
	if count <= 0 {
		return
	}
	countInt := int(count)
	today := now.UTC().Format("2006-01-02")
	limits := m.state.ImageLimits
	if limits.PerMinute > 0 || limits.PerDay > 0 {
		m.windowHitsLocked("image:global", count)
		if m.state.ImageUsage.Day != today {
			m.state.ImageUsage.Day = today
			m.state.ImageUsage.Count = 0
		}
		m.state.ImageUsage.Count = addSaturatingInt(m.state.ImageUsage.Count, countInt)
		m.state.ImageUsage.UpdatedAt = now.UTC()
	}
	if keyID == "" {
		return
	}
	kp := m.keyLocked(keyID)
	if kp == nil || normalizeImageLimits(kp.ImageLimits) == nil {
		return
	}
	m.windowHitsLocked("image:key:"+keyID, count)
	keyUsage := m.state.KeyImageUsage[keyID]
	if keyUsage.Day != today {
		keyUsage.Day = today
		keyUsage.Count = 0
	}
	keyUsage.Count = addSaturatingInt(keyUsage.Count, countInt)
	keyUsage.UpdatedAt = now.UTC()
	m.state.KeyImageUsage[keyID] = keyUsage
}

func (m *Manager) releaseImageUsageLocked(keyID string, count int64, now time.Time) {
	count = clampImageUsageCount(count)
	if count <= 0 {
		return
	}
	countInt := int(count)
	today := now.UTC().Format("2006-01-02")
	limits := m.state.ImageLimits
	if limits.PerMinute > 0 || limits.PerDay > 0 {
		if m.state.ImageUsage.Day == today {
			m.state.ImageUsage.Count = subtractFloorInt(m.state.ImageUsage.Count, countInt)
			m.state.ImageUsage.UpdatedAt = now.UTC()
		}
	}
	if keyID == "" {
		return
	}
	if m.state.KeyImageUsage == nil {
		return
	}
	keyUsage := m.state.KeyImageUsage[keyID]
	if keyUsage.Day != today {
		return
	}
	keyUsage.Count = subtractFloorInt(keyUsage.Count, countInt)
	keyUsage.UpdatedAt = now.UTC()
	m.state.KeyImageUsage[keyID] = keyUsage
}

// persistedFile wraps the state with an HMAC checksum over the exact state
// bytes so corruption or tampering fails closed on load.
type persistedFile struct {
	Checksum string          `json:"checksum"`
	State    json.RawMessage `json:"state"`
}

// reservation holds the pricing snapshot of an in-flight request: the
// estimated cost plus the rate version and per-token value it was priced
// at, so settlement bills at the reserved rate even after a rate change.
type reservation struct {
	RequestID           string
	KeyID               string
	EstCost             int64
	EstTokens           int64
	RateVersion         int
	PerToken            float64
	CreatedAt           time.Time
	ImagePreflightCount int64
}
type managerSnapshot struct {
	state        State
	balances     map[string]int64
	reservations map[string]reservation
	windows      map[string][]time.Time
}

func (m *Manager) snapshotLocked() managerSnapshot {
	balances := make(map[string]int64, len(m.balances))
	for keyID, balance := range m.balances {
		balances[keyID] = balance
	}
	reservations := make(map[string]reservation, len(m.reservations))
	for requestID, item := range m.reservations {
		reservations[requestID] = item
	}
	windows := make(map[string][]time.Time, len(m.windows))
	for scope, hits := range m.windows {
		windows[scope] = append([]time.Time(nil), hits...)
	}
	return managerSnapshot{
		state:        cloneState(m.state),
		balances:     balances,
		reservations: reservations,
		windows:      windows,
	}
}

func (m *Manager) restoreLocked(snapshot managerSnapshot) {
	m.state = snapshot.state
	m.balances = snapshot.balances
	m.reservations = snapshot.reservations
	m.windows = snapshot.windows
}

func cloneState(state State) State {
	clone := state
	clone.Keys = make([]*Key, len(state.Keys))
	for i, key := range state.Keys {
		if key != nil {
			copy := cloneKey(key)
			clone.Keys[i] = &copy
		}
	}
	clone.Ledger = append([]LedgerEntry(nil), state.Ledger...)
	clone.Rates = append([]Rate(nil), state.Rates...)
	clone.KeyImageUsage = make(map[string]ImageUsage, len(state.KeyImageUsage))
	for keyID, usage := range state.KeyImageUsage {
		clone.KeyImageUsage[keyID] = usage
	}
	return clone
}

// Manager owns the proxy-key wallet state. All mutations are serialized
// behind one lock; persistence is a single-process atomic writer. A failed
// save restores the in-memory snapshot so callers can safely retry.
type Manager struct {
	mu     sync.Mutex
	secret []byte
	path   string
	state  State

	// balances are derived counters rebuilt from the ledger on load.
	balances map[string]int64
	// reservations hold estimated credits for in-flight requests; they are
	// in-memory only.
	// ponytail: reservations are lost on restart; settlement is idempotent by
	// request id and charges actuals, so a lost reservation never
	// double-charges. Persist them if strict overspend protection across
	// restarts is needed.
	reservations map[string]reservation
	// windows tracks per-minute global image-limit timestamps.
	// ponytail: in-memory minute counters reset on restart; daily counts persist.
	windows map[string][]time.Time
}

// NewManager creates a Manager rooted at statePath. The HMAC secret comes
// from WithSecret, else KEY_POLICY_SECRET / key_policy_secret, else a
// 32-byte secret file created beside statePath with mode 0600. The secret is
// never printed or logged. Call Load to read existing state.
func NewManager(statePath string, opts ...Option) (*Manager, error) {
	if strings.TrimSpace(statePath) == "" {
		return nil, errors.New("keypolicy: empty state path")
	}
	m := &Manager{
		path:         statePath,
		state:        State{Version: StateVersion, KeyImageUsage: map[string]ImageUsage{}},
		balances:     map[string]int64{},
		reservations: map[string]reservation{},
		windows:      map[string][]time.Time{},
	}
	for _, opt := range opts {
		opt(m)
	}
	if len(m.secret) == 0 {
		secret, err := resolveSecret(statePath)
		if err != nil {
			return nil, err
		}
		m.secret = secret
	}
	return m, nil
}

// resolveSecret returns the keyed-HMAC secret: env var first, then a secret
// sidecar file (statePath + ".secret"), creating a fresh 32-byte file with
// mode 0600 when neither exists.
func resolveSecret(statePath string) ([]byte, error) {
	for _, name := range []string{SecretEnvName, SecretEnvNameLower} {
		if env := os.Getenv(name); env != "" {
			return []byte(env), nil
		}
	}
	secretPath := statePath + ".secret"
	if data, err := os.ReadFile(secretPath); err == nil {
		if len(data) == 0 {
			return nil, fmt.Errorf("keypolicy: empty secret file %s", secretPath)
		}
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("keypolicy: read secret file: %w", err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("keypolicy: generate secret: %w", err)
	}
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		return nil, fmt.Errorf("keypolicy: write secret file: %w", err)
	}
	return secret, nil
}

var (
	defaultMu  sync.RWMutex
	defaultMgr *Manager
)

// SetDefaultManager replaces the package-level singleton used by small
// integrations and tests.
func SetDefaultManager(m *Manager) {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	defaultMgr = m
}

// DefaultManager returns the package-level singleton, or nil when unset.
func DefaultManager() *Manager {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultMgr
}

// StatePath returns the wallet state file path for an auth directory.
func StatePath(authDir string) string {
	return filepath.Join(authDir, "key-policy-state.json")
}

// Load reads the state file, rebuilding derived balances. A missing file
// leaves the manager empty; a present file whose checksum does not verify
// fails closed. In-memory reservations and rate windows are reset. The
// context is reserved for future storage backends.
func (m *Manager) Load(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = State{Version: StateVersion, KeyImageUsage: map[string]ImageUsage{}}
	m.balances = map[string]int64{}
	m.reservations = map[string]reservation{}
	m.windows = map[string][]time.Time{}
	data, err := os.ReadFile(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("keypolicy: read state: %w", err)
	}
	var pf persistedFile
	if err := json.Unmarshal(data, &pf); err != nil {
		return fmt.Errorf("keypolicy: corrupt state file %s: %w", m.path, err)
	}
	expected := hmacSHA256(m.secret, pf.State)
	got, err := hex.DecodeString(pf.Checksum)
	if err != nil || !hmac.Equal(expected, got) {
		return fmt.Errorf("keypolicy: state checksum mismatch: %s", m.path)
	}
	if err := json.Unmarshal(pf.State, &m.state); err != nil {
		return fmt.Errorf("keypolicy: corrupt state file %s: %w", m.path, err)
	}
	if m.state.Version > StateVersion {
		return fmt.Errorf("keypolicy: unsupported state version %d", m.state.Version)
	}
	if m.state.KeyImageUsage == nil {
		m.state.KeyImageUsage = map[string]ImageUsage{}
	}
	balances, err := deriveBalances(m.state.Ledger)
	if err != nil {
		return err
	}
	m.balances = balances
	return nil
}

// Save writes the state atomically: temp file in the same directory, fsync,
// rename over the target, then a best-effort directory sync. The context is
// reserved for future storage backends.
func (m *Manager) Save(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	stateJSON, err := json.Marshal(m.state)
	if err != nil {
		return fmt.Errorf("keypolicy: marshal state: %w", err)
	}
	payload, err := json.Marshal(persistedFile{
		Checksum: hex.EncodeToString(hmacSHA256(m.secret, stateJSON)),
		State:    stateJSON,
	})
	if err != nil {
		return fmt.Errorf("keypolicy: marshal state file: %w", err)
	}
	dir := filepath.Dir(m.path)
	tmp, err := os.CreateTemp(dir, ".key-policy-state-*.tmp")
	if err != nil {
		return fmt.Errorf("keypolicy: create temp state: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("keypolicy: write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("keypolicy: sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("keypolicy: close temp state: %w", err)
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("keypolicy: rename state: %w", err)
	}
	if dirHandle, err := os.Open(dir); err == nil {
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

// addChecked sums a and b, reporting whether the result fits int64.
func addChecked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

func (m *Manager) appendLocked(entry LedgerEntry) error {
	next, ok := addChecked(m.balances[entry.KeyID], balanceDelta(entry))
	if !ok {
		return fmt.Errorf("%w: balance overflow for key %s", ErrInvalid, entry.KeyID)
	}
	snapshot := m.snapshotLocked()
	m.state.Ledger = append(m.state.Ledger, entry)
	m.balances[entry.KeyID] = next
	m.state.Ledger[len(m.state.Ledger)-1].BalanceAfter = next
	m.state.UpdatedAt = entry.CreatedAt
	if err := m.saveLocked(); err != nil {
		m.restoreLocked(snapshot)
		return fmt.Errorf("keypolicy: persist %s entry: %w", entry.Type, err)
	}
	return nil
}

// balanceDelta returns the balance impact of an entry. Pending (waiting_bank)
// credits only land when a payment entry resolves them as paid.
func balanceDelta(e LedgerEntry) int64 {
	if e.Type == EntryPending {
		return 0
	}
	return e.Amount
}

// entryLocked finds a ledger entry by id.
func (m *Manager) entryLocked(id string) *LedgerEntry {
	for i := range m.state.Ledger {
		if m.state.Ledger[i].ID == id {
			return &m.state.Ledger[i]
		}
	}
	return nil
}

// spendEntryLocked finds the latest spend entry for a request id.
func (m *Manager) spendEntryLocked(requestID string) (LedgerEntry, bool) {
	return m.spendEntryForKeyLocked(requestID, "")
}

func (m *Manager) spendEntryForKeyLocked(requestID, keyID string) (LedgerEntry, bool) {
	for i := len(m.state.Ledger) - 1; i >= 0; i-- {
		if e := m.state.Ledger[i]; e.Type == EntrySpend && e.RequestID == requestID && (keyID == "" || e.KeyID == keyID) {
			return e, true
		}
	}
	return LedgerEntry{}, false
}

// deriveBalances rebuilds per-key balances from the ledger, failing closed
// when the derived balance would overflow int64.
func deriveBalances(ledger []LedgerEntry) (map[string]int64, error) {
	balances := map[string]int64{}
	for _, e := range ledger {
		next, ok := addChecked(balances[e.KeyID], balanceDelta(e))
		if !ok {
			return nil, fmt.Errorf("%w: balance overflow for key %s", ErrInvalid, e.KeyID)
		}
		balances[e.KeyID] = next
	}
	return balances, nil
}

func hmacSHA256(secret, data []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(data)
	return mac.Sum(nil)
}

// windowSize is the sliding window for per-minute image limits.
const windowSize = time.Minute

// windowCountLocked returns the number of hits in the sliding window for a
// scope, pruning stale timestamps.
func (m *Manager) windowCountLocked(scope string) int {
	now := time.Now()
	hits := m.windows[scope]
	cut := 0
	for cut < len(hits) && now.Sub(hits[cut]) > windowSize {
		cut++
	}
	if cut > 0 {
		m.windows[scope] = append([]time.Time(nil), hits[cut:]...)
	}
	return len(m.windows[scope])
}

// windowHitLocked records one hit in the sliding window for a scope.
func (m *Manager) windowHitLocked(scope string) {
	m.windowHitsLocked(scope, 1)
}

// windowHitsLocked records count hits in the sliding window for a scope.
func (m *Manager) windowHitsLocked(scope string, count int64) {
	count = clampImageUsageCount(count)
	if count <= 0 {
		return
	}
	now := time.Now()
	for i := int64(0); i < count; i++ {
		m.windows[scope] = append(m.windows[scope], now)
	}
}

// debtLocked reports whether the key has an outstanding (not rolled back)
// debt payment.
func (m *Manager) debtLocked(keyID string) bool {
	for i := range m.state.Ledger {
		e := &m.state.Ledger[i]
		if e.KeyID != keyID || e.Type != EntryPayment || e.Status != PaymentDebt {
			continue
		}
		rolledBack := false
		for j := range m.state.Ledger {
			if m.state.Ledger[j].Type == EntryRollback && m.state.Ledger[j].RollsBack == e.ID {
				rolledBack = true
				break
			}
		}
		if !rolledBack {
			return true
		}
	}
	return false
}

func (m *Manager) currentRateLocked() Rate {
	if len(m.state.Rates) == 0 {
		return Rate{}
	}
	return m.state.Rates[len(m.state.Rates)-1]
}

// saturatePositive converts a float64 to int64, rounding to nearest and
// clamping to [0, math.MaxInt64]. Any non-finite or out-of-range value
// saturates at math.MaxInt64 so the conversion can never wrap negative:
// a negative cost would be stored as a reservation (inflating Available)
// or as a credit on settlement. It serves display and token conversion;
// billable charges use chargeCost, which ceils instead of rounding.
func saturatePositive(v float64) int64 {
	const max = float64(math.MaxInt64) // 2^63: values at or above this cannot fit int64
	if math.IsNaN(v) || v >= max {
		return math.MaxInt64
	}
	if r := math.Round(v); r >= max {
		return math.MaxInt64
	} else if r <= 0 {
		return 0
	} else {
		return int64(r)
	}
}

// costLocked converts tokens to credits at the current rate with nearest
// rounding; it prices credits (top-ups, grants, display conversion), not
// billable charges.
func (m *Manager) costLocked(tokens int64) int64 {
	if tokens <= 0 {
		return 0
	}
	return saturatePositive(m.currentRateLocked().PerToken * float64(tokens))
}

// chargeCost converts positive tokens into the billable credit charge at
// the given per-token rate and service-tier multiplier. Unlike
// saturatePositive, billing ceils so every positive token cost charges at
// least 1 credit, and the multiplier is folded in before the final ceil so
// tier scaling never double-rounds. Non-positive inputs cost nothing;
// overflow saturates at math.MaxInt64.
func chargeCost(tokens int64, perToken, multiplier float64) int64 {
	if tokens <= 0 || perToken <= 0 || multiplier <= 0 {
		return 0
	}
	v := perToken * multiplier * float64(tokens)
	const max = float64(math.MaxInt64)
	if math.IsNaN(v) || v >= max {
		return math.MaxInt64
	}
	if r := math.Ceil(v); r >= max {
		return math.MaxInt64
	} else if r <= 1 {
		return 1
	} else {
		return int64(r)
	}
}

// FastServiceTierMultiplier is the default billing multiplier for fast/priority
// requests on models billed at 2x. GPT-5.5 bills at 2.5x.
const FastServiceTierMultiplier = 2

var fastServiceTierMultipliers = map[string]float64{
	"gpt-5.5":       2.5,
	"gpt-5.6":       2,
	"gpt-5.6-sol":   2,
	"gpt-5.6-terra": 2,
	"gpt-5.6-luna":  2,
	"gpt-5.4":       2,
	"gpt-5.4-mini":  2,
	"gpt-5.3-codex": 2,
}

// serviceTierMultiplier returns the credit multiplier for a settled request's
// model and service tier. The response tier is the billing truth: `default`
// and unknown response tiers bill at 1; fast/priority response tiers bill at
// the model-specific fast multiplier; if the response tier is missing, the
// requested tier is used as a fallback.
func serviceTierMultiplier(model, requested, responded string) float64 {
	model = strings.ToLower(strings.TrimSpace(model))
	if tier := strings.ToLower(strings.TrimSpace(responded)); tier != "" {
		switch tier {
		case "priority", "fast":
			for prefix, mult := range fastServiceTierMultipliers {
				if model == prefix || strings.HasPrefix(model, prefix+"-") {
					return mult
				}
			}
		case "default":
			return 1
		default:
			return 1
		}
	}
	if tier := strings.ToLower(strings.TrimSpace(requested)); tier != "" {
		switch tier {
		case "priority", "fast":
			for prefix, mult := range fastServiceTierMultipliers {
				if model == prefix || strings.HasPrefix(model, prefix+"-") {
					return mult
				}
			}
		}
	}
	return 1
}

// availableLocked returns the balance minus in-flight reservations.
func (m *Manager) availableLocked(id string) int64 {
	m.pruneReservationsLocked(time.Now().UTC())
	avail := m.balances[id]
	for _, r := range m.reservations {
		if r.KeyID == id {
			avail -= r.EstCost
		}
	}
	return avail
}
