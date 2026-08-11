package keypolicy

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// LedgerEntryType classifies immutable ledger entries.
type LedgerEntryType string

const (
	// EntryTopUp credits a key immediately.
	EntryTopUp LedgerEntryType = "topup"
	// EntrySubtract debits a key by admin action.
	EntrySubtract LedgerEntryType = "subtract"
	// EntryPending parks a waiting_bank credit that has not landed yet.
	EntryPending LedgerEntryType = "pending"
	// EntryPayment resolves a pending entry: paid credits it, debt does not.
	EntryPayment LedgerEntryType = "payment"
	// EntrySpend debits a key for settled usage.
	EntrySpend LedgerEntryType = "spend"
	// EntryRefund credits a key for a refunded request.
	EntryRefund LedgerEntryType = "refund"
	// EntryRollback compensates an earlier entry; history is never mutated.
	EntryRollback LedgerEntryType = "rollback"
	// EntryRate records a versioned exchange-rate change.
	EntryRate LedgerEntryType = "rate"
)

// PaymentStatus tracks waiting_bank top-ups.
type PaymentStatus string

const (
	// PaymentPending is the initial state of a waiting_bank top-up.
	PaymentPending PaymentStatus = "waiting_bank"
	// PaymentPaid credits the pending amount.
	PaymentPaid PaymentStatus = "paid"
	// PaymentDebt parks the pending amount as outstanding debt.
	PaymentDebt PaymentStatus = "debt"
	// PaymentRejected closes the pending payment without crediting it.
	PaymentRejected PaymentStatus = "rejected"
)

// LedgerEntry is one immutable wallet mutation. Balances are derived by
// summing entries per key; rollbacks and payment resolutions append
// compensating entries rather than rewriting history.
type LedgerEntry struct {
	ID           string          `json:"id"`
	KeyID        string          `json:"key_id"`
	Type         LedgerEntryType `json:"type"`
	Amount       int64           `json:"amount"` // credits: positive credits, negative debits
	Status       PaymentStatus   `json:"status,omitempty"`
	RequestID    string          `json:"request_id,omitempty"`
	RollsBack    string          `json:"rolls_back,omitempty"`
	Resolves     string          `json:"resolves,omitempty"`
	RateVersion  int             `json:"rate_version,omitempty"`
	Tokens       int64           `json:"tokens,omitempty"`
	Images       int64           `json:"images,omitempty"`
	ServiceTier  string          `json:"service_tier,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Actor        string          `json:"actor,omitempty"`
	Note         string          `json:"note,omitempty"`
	BalanceAfter int64           `json:"balance_after"`
	CreatedAt    time.Time       `json:"created_at"`
}

// Rate is an immutable exchange-rate version; future transactions record the
// version they were priced at. Tokens and VND are an optional display pair
// (for example the preset bundle the rate was configured with) and are
// omitted when the rate was set without one.
type Rate struct {
	Version   int       `json:"version"`
	PerToken  float64   `json:"per_token"`        // credits per token
	Tokens    int64     `json:"tokens,omitempty"` // display: token bundle size
	VND       int64     `json:"vnd,omitempty"`    // display: bundle price in VND
	CreatedAt time.Time `json:"created_at"`
}

// AdjustRequest describes an admin wallet mutation. For "add" and "pending",
// exactly one of Amount (raw credits), Tokens (preset bundle priced at the
// active rate), or VND (manual top-up, amount is the VND figure) must be
// positive; the server derives the recorded amount, tokens, and rate version.
// "subtract" only takes Amount.
type AdjustRequest struct {
	Kind           string // "add", "subtract", or "pending"
	Amount         int64
	Tokens         int64
	VND            int64
	Reason         string
	Actor          string
	Note           string
	IdempotencyKey string
}

// adjustReplayMatches reports whether a retried AdjustRequest is the same
// operation and monetary payload as an existing ledger entry. Token-bundle
// requests match on the exact original token input rather than a repriced
// amount, so retries survive later rate changes; raw amounts and VND
// figures must match exactly.
func adjustReplayMatches(req AdjustRequest, entry LedgerEntry) bool {
	var wantType LedgerEntryType
	switch req.Kind {
	case "add":
		wantType = EntryTopUp
	case "pending":
		wantType = EntryPending
	case "subtract":
		wantType = EntrySubtract
	default:
		return false
	}
	if entry.Type != wantType {
		return false
	}
	if req.Kind == "subtract" {
		return entry.Amount == -req.Amount
	}
	switch {
	case req.Tokens > 0:
		return entry.Tokens == req.Tokens
	case req.VND > 0:
		return entry.Amount == req.VND
	default:
		return entry.Amount == req.Amount
	}
}

// Adjust applies an admin wallet mutation: "add" credits immediately,
// "subtract" debits immediately, "pending" parks a waiting_bank credit that
// only lands when SetPaymentStatus resolves it as paid. Token and VND
// top-ups derive their amount server-side and record the tokens and rate
// version they were priced at. A retry with the same key and idempotency
// key must repeat the exact same operation and monetary payload (token
// bundles match on the exact token input, never a repriced amount); any
// other reuse of the key is rejected.
func (m *Manager) Adjust(ctx context.Context, id string, req AdjustRequest) (LedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.Amount < 0 || req.Tokens < 0 || req.VND < 0 {
		return LedgerEntry{}, fmt.Errorf("%w: amount, tokens, and vnd must not be negative", ErrInvalid)
	}
	if req.Kind == "subtract" && (req.Tokens > 0 || req.VND > 0) {
		return LedgerEntry{}, fmt.Errorf("%w: subtract takes amount, not tokens or vnd", ErrInvalid)
	}
	amount, tokens, rateVersion := req.Amount, req.Tokens, 0
	if req.Kind == "add" || req.Kind == "pending" {
		sources := 0
		if req.Amount > 0 {
			sources++
		}
		if req.Tokens > 0 {
			sources++
		}
		if req.VND > 0 {
			sources++
		}
		if sources != 1 {
			return LedgerEntry{}, fmt.Errorf("%w: exactly one of amount, tokens, or vnd must be positive", ErrInvalid)
		}
		if req.Tokens > 0 {
			rate := m.currentRateLocked()
			if rate.PerToken <= 0 {
				return LedgerEntry{}, fmt.Errorf("%w: active rate required for token top-up", ErrInvalid)
			}
			amount = m.costLocked(req.Tokens)
			rateVersion = rate.Version
		} else if req.VND > 0 {
			amount = req.VND
			if rate := m.currentRateLocked(); rate.PerToken > 0 {
				tokens = saturatePositive(float64(req.VND) / rate.PerToken)
				rateVersion = rate.Version
			}
		}
	}
	if amount <= 0 {
		return LedgerEntry{}, fmt.Errorf("%w: amount must be positive", ErrInvalid)
	}
	if m.keyActiveLocked(id) == nil {
		return LedgerEntry{}, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	requestID := strings.TrimSpace(req.IdempotencyKey)
	if requestID == "" {
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key is required", ErrInvalid)
	}
	for i := len(m.state.Ledger) - 1; i >= 0; i-- {
		entry := m.state.Ledger[i]
		if entry.KeyID != id || entry.RequestID != requestID {
			continue
		}
		if adjustReplayMatches(req, entry) {
			return entry, nil
		}
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key %s already used with a different operation", ErrInvalid, requestID)
	}
	var entry LedgerEntry
	switch req.Kind {
	case "add":
		entry = LedgerEntry{ID: newID(), KeyID: id, Type: EntryTopUp, Amount: amount,
			Tokens: tokens, RateVersion: rateVersion,
			RequestID: requestID, Reason: strings.TrimSpace(req.Reason), Actor: strings.TrimSpace(req.Actor),
			Note: strings.TrimSpace(req.Note), CreatedAt: time.Now().UTC()}
	case "subtract":
		if m.balances[id] < req.Amount {
			return LedgerEntry{}, fmt.Errorf("%w: key %s has %d, needs %d", ErrInsufficientBalance, id, m.balances[id], req.Amount)
		}
		entry = LedgerEntry{ID: newID(), KeyID: id, Type: EntrySubtract, Amount: -req.Amount,
			RequestID: requestID, Reason: strings.TrimSpace(req.Reason), Actor: strings.TrimSpace(req.Actor),
			Note: strings.TrimSpace(req.Note), CreatedAt: time.Now().UTC()}
	case "pending":
		entry = LedgerEntry{ID: newID(), KeyID: id, Type: EntryPending, Amount: amount,
			Tokens: tokens, RateVersion: rateVersion,
			RequestID: requestID, Status: PaymentPending, Reason: strings.TrimSpace(req.Reason),
			Actor: strings.TrimSpace(req.Actor), Note: strings.TrimSpace(req.Note), CreatedAt: time.Now().UTC()}
	default:
		return LedgerEntry{}, fmt.Errorf("%w: kind %q must be add, subtract, or pending", ErrInvalid, req.Kind)
	}
	if err := m.appendLocked(entry); err != nil {
		return LedgerEntry{}, err
	}
	return m.state.Ledger[len(m.state.Ledger)-1], nil
}

// SetPaymentStatus resolves a waiting_bank (pending) entry: "paid" credits
// it, "debt" parks it as outstanding debt that blocks the key. A pending
// entry resolves at most once and retries are idempotent by idempotencyKey.
func (m *Manager) SetPaymentStatus(ctx context.Context, id, entryID string, status PaymentStatus, actor, note, idempotencyKey string) (LedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if status != PaymentPaid && status != PaymentDebt && status != PaymentRejected {
		return LedgerEntry{}, fmt.Errorf("%w: status must be paid, debt, or rejected", ErrInvalid)
	}
	ref := m.entryLocked(entryID)
	if ref == nil {
		return LedgerEntry{}, fmt.Errorf("%w: ledger entry %s", ErrNotFound, entryID)
	}
	if ref.KeyID != id || ref.Type != EntryPending || ref.Status != PaymentPending {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s is not a pending credit for key %s", ErrInvalid, entryID, id)
	}
	requestID := strings.TrimSpace(idempotencyKey)
	if requestID == "" {
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key is required", ErrInvalid)
	}
	for i := len(m.state.Ledger) - 1; i >= 0; i-- {
		entry := m.state.Ledger[i]
		if entry.RequestID != requestID {
			continue
		}
		if entry.KeyID == id && entry.Resolves == entryID && entry.Status == status {
			return entry, nil
		}
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key already used", ErrInvalid)
	}
	if m.resolvedLocked(entryID) || m.rolledBackLocked(entryID) {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s is already resolved", ErrInvalid, entryID)
	}
	amount := int64(0)
	if status == PaymentPaid {
		amount = ref.Amount
	}
	entry := LedgerEntry{
		ID: newID(), KeyID: id, Type: EntryPayment, Amount: amount, Status: status,
		RequestID: requestID, Resolves: ref.ID, Reason: "payment " + string(status),
		Tokens: ref.Tokens, RateVersion: ref.RateVersion,
		Actor: strings.TrimSpace(actor), Note: strings.TrimSpace(note), CreatedAt: time.Now().UTC(),
	}
	if err := m.appendLocked(entry); err != nil {
		return LedgerEntry{}, err
	}
	return m.state.Ledger[len(m.state.Ledger)-1], nil
}

func (m *Manager) resolvedLocked(entryID string) bool {
	for i := range m.state.Ledger {
		if m.state.Ledger[i].Resolves == entryID {
			return true
		}
	}
	return false
}

func (m *Manager) rolledBackLocked(entryID string) bool {
	for i := range m.state.Ledger {
		if m.state.Ledger[i].Type == EntryRollback && m.state.Ledger[i].RollsBack == entryID {
			return true
		}
	}
	return false
}

// Rollback appends a compensating entry for an earlier ledger entry. Original
// entries are immutable; rolling back a rollback, a rate change, or a pending
// entry that already has a payment resolution is rejected. A resolved pending
// is corrected by rolling back its resolution entry instead.
func (m *Manager) Rollback(ctx context.Context, id, entryID, actor, note, idempotencyKey string) (LedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref := m.entryLocked(entryID)
	if ref == nil {
		return LedgerEntry{}, fmt.Errorf("%w: ledger entry %s", ErrNotFound, entryID)
	}
	if ref.KeyID != id {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s does not belong to key %s", ErrInvalid, entryID, id)
	}
	if ref.Type == EntryRollback || ref.Type == EntryRate {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s cannot be rolled back", ErrInvalid, entryID)
	}
	requestID := strings.TrimSpace(idempotencyKey)
	if requestID == "" {
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key is required", ErrInvalid)
	}
	for i := len(m.state.Ledger) - 1; i >= 0; i-- {
		entry := m.state.Ledger[i]
		if entry.RequestID != requestID {
			continue
		}
		if entry.KeyID == id && entry.RollsBack == entryID {
			return entry, nil
		}
		return LedgerEntry{}, fmt.Errorf("%w: idempotency key already used", ErrInvalid)
	}
	if m.resolvedLocked(entryID) {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s is already resolved by a payment; roll back the resolution entry instead", ErrInvalid, entryID)
	}
	if m.rolledBackLocked(entryID) {
		return LedgerEntry{}, fmt.Errorf("%w: entry %s is already rolled back", ErrInvalid, entryID)
	}
	entry := LedgerEntry{
		ID: newID(), KeyID: ref.KeyID, Type: EntryRollback, Amount: -balanceDelta(*ref),
		RequestID: requestID, RollsBack: ref.ID, Reason: "rollback",
		Actor: strings.TrimSpace(actor), Note: strings.TrimSpace(note), CreatedAt: time.Now().UTC(),
	}
	if err := m.appendLocked(entry); err != nil {
		return LedgerEntry{}, err
	}
	return m.state.Ledger[len(m.state.Ledger)-1], nil
}

// Ledger returns ledger entries for a key, newest first; id "" returns all.
func (m *Manager) Ledger(id string) []LedgerEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]LedgerEntry, 0)
	for i := len(m.state.Ledger) - 1; i >= 0; i-- {
		e := m.state.Ledger[i]
		if id != "" && e.KeyID != id {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Balance returns the ledger-derived balance for a key.
func (m *Manager) Balance(id string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keyActiveLocked(id) == nil {
		return 0, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	return m.balances[id], nil
}

// Available returns the balance minus in-flight reservations.
func (m *Manager) Available(id string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keyActiveLocked(id) == nil {
		return 0, fmt.Errorf("%w: key %s", ErrNotFound, id)
	}
	return m.availableLocked(id), nil
}

// TokenTotals is the wallet-facing token view for one key. Budget is the
// active token grant, Used is settled active usage, and Available subtracts
// both Used and in-flight reservations. Token-bearing ledger rows are never
// repriced by later rate changes; credit-only legacy rows use the active rate.
type TokenTotals struct {
	Budget    int64
	Available int64
	Used      int64
}

// TokenTotals returns token budget, available, and used values derived from
// the active ledger rows for a key. Rolled-back rows are ignored as if the
// original mutation never happened.
func (m *Manager) TokenTotals(id string) TokenTotals {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keyActiveLocked(id) == nil {
		return TokenTotals{}
	}
	m.pruneReservationsLocked(time.Now().UTC())
	rolledBack := map[string]bool{}
	for i := range m.state.Ledger {
		entry := m.state.Ledger[i]
		if entry.Type == EntryRollback && entry.RollsBack != "" {
			rolledBack[entry.RollsBack] = true
		}
	}
	var grantTokens int64
	var usedTokens int64
	var creditBudget int64
	var creditSpend int64
	for i := range m.state.Ledger {
		entry := m.state.Ledger[i]
		if entry.KeyID != id || entry.Type == EntryRollback || rolledBack[entry.ID] {
			continue
		}
		switch entry.Type {
		case EntryTopUp:
			if entry.Tokens > 0 {
				grantTokens += entry.Tokens
			} else {
				creditBudget += entry.Amount
			}
		case EntryPayment:
			if entry.Status != PaymentPaid {
				continue
			}
			if entry.Tokens > 0 {
				grantTokens += entry.Tokens
			} else {
				creditBudget += entry.Amount
			}
		case EntrySpend:
			if entry.Tokens > 0 {
				usedTokens += entry.Tokens
			} else if entry.Amount < 0 {
				creditSpend += -entry.Amount
			}
		case EntrySubtract, EntryRefund:
			creditBudget += entry.Amount
		}
	}
	perToken := m.currentRateLocked().PerToken
	used := usedTokens + creditsToTokens(creditSpend, perToken)
	budget := grantTokens + creditsToTokens(creditBudget, perToken)
	if budget < 0 {
		budget = 0
	}
	var reservedTokens int64
	for _, item := range m.reservations {
		if item.KeyID == id {
			reservedTokens += item.EstTokens
		}
	}
	available := budget - used - reservedTokens
	if available < 0 {
		available = 0
	}
	return TokenTotals{Budget: budget, Available: available, Used: used}
}

func creditsToTokens(credits int64, perToken float64) int64 {
	if perToken <= 0 {
		return 0
	}
	if credits < 0 {
		return -saturatePositive(math.Abs(float64(credits)) / perToken)
	}
	return saturatePositive(float64(credits) / perToken)
}

// GetRate returns the current exchange rate; an empty wallet prices at 0.
func (m *Manager) GetRate() Rate {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.currentRateLocked()
}

// SetRate appends a new exchange-rate version and records it in the ledger.
// Rate changes never repricate historical entries. A supplied Tokens/VND
// display pair is snapshotted with the rate; the pair must be all-or-nothing.
func (m *Manager) SetRate(ctx context.Context, rate Rate, actor, note string) (LedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rate.PerToken <= 0 || math.IsNaN(rate.PerToken) || math.IsInf(rate.PerToken, 0) {
		return LedgerEntry{}, fmt.Errorf("%w: rate must be a finite positive number", ErrInvalid)
	}
	if rate.Tokens < 0 || rate.VND < 0 || (rate.Tokens > 0) != (rate.VND > 0) {
		return LedgerEntry{}, fmt.Errorf("%w: tokens and vnd must be supplied together as non-negative values", ErrInvalid)
	}
	version := 1
	if len(m.state.Rates) > 0 {
		version = m.state.Rates[len(m.state.Rates)-1].Version + 1
	}
	snapshot := m.snapshotLocked()
	snap := Rate{Version: version, PerToken: rate.PerToken, Tokens: rate.Tokens, VND: rate.VND, CreatedAt: time.Now().UTC()}
	m.state.Rates = append(m.state.Rates, snap)
	entry := LedgerEntry{
		ID: newID(), Type: EntryRate, RateVersion: version,
		Reason: "rate change", Actor: strings.TrimSpace(actor), Note: strings.TrimSpace(note),
		CreatedAt: snap.CreatedAt,
	}
	if err := m.appendLocked(entry); err != nil {
		m.restoreLocked(snapshot)
		return LedgerEntry{}, err
	}
	return m.state.Ledger[len(m.state.Ledger)-1], nil
}

// RequestMeta describes an inbound request for policy evaluation.
type RequestMeta struct {
	RawKey      string
	KeyID       string
	RequestID   string
	Path        string
	Method      string
	Model       string
	ServiceTier string
	AuthIndex   string
	Generate    bool
}

// Decision is the outcome of policy evaluation. Allowed=false carries an
// HTTP status code and a machine-readable code for the policy gate.
type Decision struct {
	Allowed    bool
	StatusCode int
	Code       string
	Message    string
	KeyID      string
}

// Decision codes returned by Evaluate and Reserve.
const (
	CodeOK                 = "ok"
	CodeInvalidKey         = "invalid_key"
	CodeKeyPaused          = "key_paused"
	CodeDebt               = "debt"
	CodeImageLimit         = "image_limit"
	CodeInsufficient       = "insufficient_balance"
	CodeModelNotAllowed    = "model_not_allowed"
	CodeTokenLimitRequired = "token_limit_required"
	CodeRateRequired       = "rate_required"
)

const reservationTTL = time.Hour

// Evaluate checks an inbound request against the key's policy without
// reserving credits. Use Reserve for the enforcement path.
func (m *Manager) Evaluate(meta RequestMeta) Decision {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.evaluateLocked(meta)
}

func (m *Manager) evaluateLocked(meta RequestMeta) Decision {
	var kp *Key
	if id := strings.TrimSpace(meta.KeyID); id != "" {
		kp = m.keyActiveLocked(id)
	} else if raw := strings.TrimSpace(meta.RawKey); raw != "" {
		kp = m.keyByDigestLocked(DigestKey(m.secret, raw))
	}
	if kp == nil || kp.DeletedAt != nil {
		return Decision{StatusCode: 401, Code: CodeInvalidKey, Message: "unknown proxy key"}
	}
	deny := func(status int, code, msg string) Decision {
		return Decision{StatusCode: status, Code: code, Message: msg, KeyID: kp.ID}
	}
	if !kp.Enabled {
		return deny(403, CodeKeyPaused, "key is paused")
	}
	if m.debtLocked(kp.ID) {
		return deny(402, CodeDebt, "key has outstanding debt")
	}
	if meta.Generate && len(kp.Models) > 0 {
		model := strings.TrimSpace(meta.Model)
		if model == "" || !containsString(kp.Models, model) {
			return deny(403, CodeModelNotAllowed, "model is not allowed")
		}
	}
	if meta.Generate && m.currentRateLocked().PerToken <= 0 {
		return deny(http.StatusServiceUnavailable, CodeRateRequired, "wallet token rate is not configured")
	}
	if meta.Generate && m.currentRateLocked().PerToken > 0 && m.balances[kp.ID] <= 0 {
		return deny(402, CodeInsufficient, "zero wallet balance")
	}
	return Decision{Allowed: true, StatusCode: 200, Code: CodeOK, KeyID: kp.ID}
}

func containsString(values []string, want string) bool {
	for i := range values {
		if strings.TrimSpace(values[i]) == want {
			return true
		}
	}
	return false
}

// Reserve evaluates the request and holds estimated credits so concurrent
// requests cannot overspend the balance.
// The returned LedgerEntry is a synthetic in-memory reservation marker, not a
// persisted ledger row.
func (m *Manager) Reserve(ctx context.Context, meta RequestMeta, estimatedTokens int64) (LedgerEntry, Decision) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneReservationsLocked(time.Now().UTC())
	dec := m.evaluateLocked(meta)
	if !dec.Allowed {
		return LedgerEntry{}, dec
	}
	rate := m.currentRateLocked()
	if estimatedTokens <= 0 && rate.PerToken > 0 {
		return LedgerEntry{}, Decision{StatusCode: http.StatusBadRequest, Code: CodeTokenLimitRequired, Message: "token limit is required", KeyID: dec.KeyID}
	}
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}
	requestID := strings.TrimSpace(meta.RequestID)
	if requestID == "" {
		requestID = newID()
	}
	reservationID := reservationKey(dec.KeyID, requestID)
	if existing, ok := m.reservations[reservationID]; ok {
		return LedgerEntry{KeyID: existing.KeyID, Type: EntrySpend, Amount: -existing.EstCost, Tokens: existing.EstTokens, RateVersion: existing.RateVersion, RequestID: requestID, Reason: "reservation"}, dec
	}
	estCost := chargeCost(estimatedTokens, rate.PerToken, serviceTierMultiplier(meta.Model, meta.ServiceTier, ""))
	if estCost > m.availableLocked(dec.KeyID) {
		return LedgerEntry{}, Decision{StatusCode: http.StatusPaymentRequired, Code: CodeInsufficient,
			Message: "estimated usage exceeds available balance", KeyID: dec.KeyID}
	}
	m.reservations[reservationID] = reservation{RequestID: requestID, KeyID: dec.KeyID, EstCost: estCost, EstTokens: estimatedTokens, RateVersion: rate.Version, PerToken: rate.PerToken, CreatedAt: time.Now().UTC()}
	return LedgerEntry{KeyID: dec.KeyID, Type: EntrySpend, Amount: -estCost, Tokens: estimatedTokens, RateVersion: rate.Version, RequestID: requestID, Reason: "reservation"}, dec
}

// UsageMeta describes settled usage for one request.
type UsageMeta struct {
	RawKey              string
	KeyID               string
	RequestID           string
	Model               string
	Provider            string
	AuthIndex           string
	ServiceTier         string
	ResponseServiceTier string
	TotalTokens         int64
	ImageCount          int64
	ImagePreflightCount int64
	Failed              bool
	Generate            bool
}

// SettleUsage posts the actual spend for a request. Settlement is idempotent
// by request id: a repeated call returns the existing spend entry without
// charging twice. A reserved request is billed at its reservation's rate
// snapshot with the response service-tier multiplier; an unreserved request
// is billed at the current rate. The entry records the rate version the
// charge was priced at. Failed requests and non-generation requests are
// skipped and their reservation, if any, is released without charge.
func (m *Manager) SettleUsage(ctx context.Context, meta UsageMeta) (LedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneReservationsLocked(time.Now().UTC())
	requestID := strings.TrimSpace(meta.RequestID)
	if requestID == "" {
		return LedgerEntry{}, fmt.Errorf("%w: empty request id", ErrInvalid)
	}
	keyID := strings.TrimSpace(meta.KeyID)
	if keyID == "" {
		if raw := strings.TrimSpace(meta.RawKey); raw != "" {
			if kp := m.keyByDigestLocked(DigestKey(m.secret, raw)); kp != nil {
				keyID = kp.ID
			}
		}
	}
	if keyID != "" {
		if entry, ok := m.spendEntryForKeyLocked(requestID, keyID); ok {
			return entry, nil
		}
	}
	reservationID := reservationKey(keyID, requestID)
	res, reserved := m.reservations[reservationID]
	if meta.TotalTokens < 0 {
		delete(m.reservations, reservationID)
		return LedgerEntry{}, fmt.Errorf("%w: negative token count", ErrInvalid)
	}
	if meta.ImageCount < 0 {
		delete(m.reservations, reservationID)
		return LedgerEntry{}, fmt.Errorf("%w: negative image count", ErrInvalid)
	}
	if meta.ImagePreflightCount < 0 {
		delete(m.reservations, reservationID)
		return LedgerEntry{}, fmt.Errorf("%w: negative image preflight count", ErrInvalid)
	}
	if meta.Failed {
		if !reserved || res.ImagePreflightCount <= 0 {
			delete(m.reservations, reservationID)
			return LedgerEntry{}, nil
		}
		snapshot := m.snapshotLocked()
		delete(m.reservations, reservationID)
		m.releaseImageUsageLocked(keyID, res.ImagePreflightCount, time.Now().UTC())
		m.state.UpdatedAt = time.Now().UTC()
		if err := m.saveLocked(); err != nil {
			m.restoreLocked(snapshot)
			return LedgerEntry{}, err
		}
		return LedgerEntry{}, nil
	}
	if !meta.Generate && !reserved {
		return LedgerEntry{}, nil
	}
	if keyID == "" {
		return LedgerEntry{}, fmt.Errorf("%w: unknown key for request %s", ErrNotFound, requestID)
	}
	mult := serviceTierMultiplier(meta.Model, meta.ServiceTier, meta.ResponseServiceTier)
	var cost int64
	var rateVersion int
	if reserved {
		// Bill at the rate the reservation was priced at; the response tier
		// multiplier is applied to that snapshot.
		cost = chargeCost(meta.TotalTokens, res.PerToken, mult)
		rateVersion = res.RateVersion
	} else {
		rate := m.currentRateLocked()
		cost = chargeCost(meta.TotalTokens, rate.PerToken, mult)
		rateVersion = rate.Version
	}
	tier := strings.TrimSpace(meta.ResponseServiceTier)
	if tier == "" {
		tier = strings.TrimSpace(meta.ServiceTier)
	}
	snapshot := m.snapshotLocked()
	delete(m.reservations, reservationID)
	imageCount := meta.ImageCount
	extraImages := imageCount - meta.ImagePreflightCount
	if extraImages > 0 {
		m.recordImageUsageLocked(keyID, extraImages, time.Now().UTC())
		m.state.UpdatedAt = time.Now().UTC()
	}

	entry := LedgerEntry{
		ID: newID(), KeyID: keyID, Type: EntrySpend, Amount: -cost,
		RequestID: requestID, RateVersion: rateVersion,
		Tokens: meta.TotalTokens, Images: imageCount, ServiceTier: tier,
		Reason: "usage settlement", CreatedAt: time.Now().UTC(),
	}
	if err := m.appendLocked(entry); err != nil {
		m.restoreLocked(snapshot)
		return LedgerEntry{}, err
	}
	return m.state.Ledger[len(m.state.Ledger)-1], nil
}

func (m *Manager) pruneReservationsLocked(now time.Time) {
	for requestID, item := range m.reservations {
		if now.Sub(item.CreatedAt) > reservationTTL {
			delete(m.reservations, requestID)
		}
	}
}

func reservationKey(keyID, requestID string) string {
	return strings.TrimSpace(keyID) + "\x00" + strings.TrimSpace(requestID)
}

// UsageSummary aggregates ledger activity for a key. Window "" or "all"
// spans the whole ledger; "today" spans the current UTC day; "1d", "3d",
// "7d", and "30d" span that many trailing days; any other window returns an
// empty summary. Amounts are VND/credits, so the VND totals mirror the
// credit totals by construction.
type UsageSummary struct {
	KeyID           string
	Window          string
	Requests        int64
	TotalTokens     int64
	TotalImages     int64
	TotalSpend      int64 // credits debited for usage
	TotalCredits    int64 // top-ups plus paid payments
	TotalRefund     int64 // credits returned
	TotalVNDSpend   int64 // VND debited for usage (same as TotalSpend)
	TotalVNDCredits int64 // VND credited (same as TotalCredits)
	PendingBank     int64 // unresolved waiting_bank credit amounts
	Debt            int64 // unresolved debt payment amounts
}

// UsageSummary returns the aggregated ledger activity for a key within the
// requested window.
func (m *Manager) UsageSummary(id, window string) UsageSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	var since time.Time
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "", "all":
	case "today":
		now := time.Now().UTC()
		since = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	case "1d", "3d", "7d", "30d":
		days, _ := strconv.Atoi(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(window)), "d"))
		since = time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	default:
		return UsageSummary{KeyID: id, Window: window}
	}
	resolved := map[string]bool{}
	rolledBack := map[string]bool{}
	for i := range m.state.Ledger {
		e := m.state.Ledger[i]
		if e.Resolves != "" {
			resolved[e.Resolves] = true
		}
		if e.Type == EntryRollback && e.RollsBack != "" {
			rolledBack[e.RollsBack] = true
		}
	}
	var sum UsageSummary
	sum.KeyID = id
	sum.Window = window
	for i := range m.state.Ledger {
		e := m.state.Ledger[i]
		if e.KeyID != id {
			continue
		}
		if !since.IsZero() && e.CreatedAt.Before(since) {
			continue
		}
		if e.Type == EntryRollback || rolledBack[e.ID] {
			continue
		}
		switch e.Type {
		case EntrySpend:
			sum.Requests++
			sum.TotalTokens += e.Tokens
			sum.TotalImages += e.Images
			sum.TotalSpend += -e.Amount
			sum.TotalVNDSpend += -e.Amount
		case EntryTopUp, EntryPayment:
			if e.Amount > 0 {
				sum.TotalCredits += e.Amount
				sum.TotalVNDCredits += e.Amount
			}
		case EntryRefund:
			sum.TotalRefund += e.Amount
		}
		if e.Type == EntryPending && e.Status == PaymentPending && !resolved[e.ID] && !rolledBack[e.ID] {
			sum.PendingBank += e.Amount
		}
		if e.Type == EntryPayment && e.Status == PaymentDebt && !rolledBack[e.ID] {
			if ref := m.entryLocked(e.Resolves); ref != nil {
				sum.Debt += ref.Amount
			}
		}
	}
	return sum
}
