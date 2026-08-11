package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
)

const keyPolicyPageLimit = 100

func boundedPage(c *gin.Context) (int, int) {
	offset := nonNegativeInt(c.Query("offset"))
	limit := nonNegativeInt(c.Query("limit"))
	if limit <= 0 || limit > keyPolicyPageLimit {
		limit = keyPolicyPageLimit
	}
	return offset, limit
}

func (h *Handler) SetKeyPolicyManager(manager *keypolicy.Manager) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.keyPolicyManager = manager
	h.mu.Unlock()
}

func (h *Handler) keyPolicies() *keypolicy.Manager {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	manager := h.keyPolicyManager
	h.mu.Unlock()
	if manager != nil {
		return manager
	}
	return keypolicy.DefaultManager()
}

func (h *Handler) GetKeyPolicies(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	keys := manager.ListKeys()
	active := make([]keypolicy.Key, 0, len(keys))
	for _, key := range keys {
		if key.DeletedAt == nil {
			active = append(active, key)
		}
	}
	offset, limit := boundedPage(c)
	if offset > len(active) {
		offset = len(active)
	}
	end := offset + limit
	if end > len(active) {
		end = len(active)
	}
	items := make([]gin.H, 0, end-offset)
	for i := offset; i < end; i++ {
		items = append(items, safeKey(active[i], manager))
	}
	c.JSON(http.StatusOK, gin.H{"keys": items, "rate": manager.GetRate(), "total": len(active), "offset": offset, "limit": limit})
}

func (h *Handler) PostKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		Owner       string                      `json:"owner"`
		Name        string                      `json:"name"`
		Key         json.RawMessage             `json:"key"`
		Models      []string                    `json:"models"`
		Tokens      int64                       `json:"tokens"`
		ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Key != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "raw key import is not supported; wallet keys are server-generated"})
		return
	}
	if req.Tokens <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "initial tokens must be a positive number"})
		return
	}
	secret, key, err := manager.GenerateKey(c.Request.Context(), keypolicy.CreateKeyRequest{Owner: req.Owner, Name: req.Name, Models: req.Models, Tokens: req.Tokens, ImageLimits: req.ImageLimits})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{"key": safeKey(key, manager), "secret": secret})
}

func (h *Handler) GetKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	key, ok := manager.GetKey(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "key not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": safeKey(key, manager), "usage": manager.UsageSummary(key.ID, c.DefaultQuery("window", "all"))})
}

func (h *Handler) PatchKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		Owner       *string                     `json:"owner"`
		Name        *string                     `json:"name"`
		Enabled     *bool                       `json:"enabled"`
		Models      []string                    `json:"models"`
		ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	key, err := manager.PatchKey(c.Request.Context(), c.Param("id"), keypolicy.KeyPatch{Owner: req.Owner, Name: req.Name, Enabled: req.Enabled, Models: req.Models, ImageLimits: req.ImageLimits})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": safeKey(key, manager)})
}

func (h *Handler) DeleteKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	key, err := manager.DeleteKey(c.Request.Context(), c.Param("id"), "admin", "")
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": safeKey(key, manager)})
}

func (h *Handler) ReissueKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	secret, key, err := manager.Reissue(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"key": safeKey(key, manager), "secret": secret})
}

// CopyKeyPolicy returns the current raw secret of a key, but only when it
// was persisted as AES-GCM ciphertext by a post-copy-support create or
// reissue. Legacy keys (digest-only rows) report unavailable without any
// mutation, so the caller must reissue first. The response is never cached
// because it contains the raw secret.
func (h *Handler) CopyKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	secret, _, available, err := manager.CopyKey(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	if !available {
		c.JSON(http.StatusOK, gin.H{"available": false, "requires_reissue": true})
		return
	}
	c.JSON(http.StatusOK, gin.H{"available": true, "secret": secret})
}

func (h *Handler) PauseKeyPolicy(c *gin.Context)  { h.setKeyPolicyEnabled(c, false) }
func (h *Handler) ResumeKeyPolicy(c *gin.Context) { h.setKeyPolicyEnabled(c, true) }

func (h *Handler) setKeyPolicyEnabled(c *gin.Context, enabled bool) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	key, err := manager.PatchKey(c.Request.Context(), c.Param("id"), keypolicy.KeyPatch{Enabled: &enabled})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": safeKey(key, manager)})
}

func (h *Handler) AdjustKeyPolicy(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		Kind           string `json:"kind"`
		Mode           string `json:"mode"`
		Amount         int64  `json:"amount"`
		Tokens         int64  `json:"tokens"`
		VND            int64  `json:"vnd"`
		Reason         string `json:"reason"`
		Note           string `json:"note"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = strings.TrimSpace(req.Mode)
	}
	entry, err := manager.Adjust(c.Request.Context(), c.Param("id"), keypolicy.AdjustRequest{Kind: kind, Amount: req.Amount, Tokens: req.Tokens, VND: req.VND, Reason: req.Reason, Actor: "admin", Note: req.Note, IdempotencyKey: req.IdempotencyKey})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"entry": entry})
}

func (h *Handler) GetKeyPolicyLedger(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	entries := manager.Ledger(c.Query("key_id"))
	rolledBack := map[string]bool{}
	for i := range entries {
		if e := entries[i]; e.Type == keypolicy.EntryRollback && e.RollsBack != "" {
			rolledBack[e.RollsBack] = true
		}
	}
	offset, limit := boundedPage(c)
	if offset > len(entries) {
		offset = len(entries)
	}
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	items := make([]gin.H, 0, end-offset)
	for i := offset; i < end; i++ {
		item := ledgerEntryJSON(entries[i])
		item["rolled_back"] = rolledBack[entries[i].ID]
		items = append(items, item)
	}
	c.JSON(http.StatusOK, gin.H{"entries": items, "total": len(entries)})
}

func (h *Handler) RollbackKeyPolicyLedger(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		KeyID          string `json:"key_id"`
		Note           string `json:"note"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entry, err := manager.Rollback(c.Request.Context(), strings.TrimSpace(req.KeyID), c.Param("id"), "admin", req.Note, req.IdempotencyKey)
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"entry": entry})
}

func (h *Handler) GetKeyPolicyPayments(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	entries := manager.Ledger(c.Query("key_id"))
	// A pending entry and its payment resolution are one logical payment.
	// Rollbacks close the pending row as well, so it must not regain actions.
	resolved := map[string]keypolicy.LedgerEntry{}
	rolledBack := map[string]bool{}
	rollbackBy := map[string]keypolicy.LedgerEntry{}
	pendingIDs := map[string]bool{}
	for i := range entries {
		e := entries[i]
		switch e.Type {
		case keypolicy.EntryPending:
			pendingIDs[e.ID] = true
		case keypolicy.EntryPayment:
			if e.Resolves != "" {
				resolved[e.Resolves] = e
			}
		case keypolicy.EntryRollback:
			if e.RollsBack != "" {
				rolledBack[e.RollsBack] = true
				rollbackBy[e.RollsBack] = e
			}
		}
	}
	allPayments := make([]gin.H, 0, len(entries))
	for i := range entries {
		e := entries[i]
		if e.Type != keypolicy.EntryPending && e.Type != keypolicy.EntryPayment {
			continue
		}
		// The pending record is the canonical row. A standalone payment record
		// is retained for compatibility with older state that lacks its pending
		// record, but never duplicate a known pending payment.
		if e.Type == keypolicy.EntryPayment && e.Resolves != "" && pendingIDs[e.Resolves] {
			continue
		}
		item := ledgerEntryJSON(e)
		item["resolved"] = false
		item["actionable"] = false
		if e.Type == keypolicy.EntryPending {
			if r, ok := resolved[e.ID]; ok {
				item["resolved"] = true
				item["resolution_status"] = r.Status
				item["resolved_by"] = r.ID
				item["resolved_at"] = r.CreatedAt
				item["resolution_rolled_back"] = rolledBack[r.ID]
			} else if rb, ok := rollbackBy[e.ID]; ok {
				item["resolved"] = true
				item["resolution_status"] = "rolled_back"
				item["resolved_by"] = rb.ID
				item["resolved_at"] = rb.CreatedAt
				item["resolution_rolled_back"] = true
			} else {
				item["actionable"] = true
				item["resolution_status"] = ""
			}
		}
		if e.Type == keypolicy.EntryPayment {
			item["resolved"] = true
			if rolledBack[e.ID] {
				item["resolution_rolled_back"] = true
			}
		}
		allPayments = append(allPayments, item)
	}
	offset, limit := boundedPage(c)
	if offset > len(allPayments) {
		offset = len(allPayments)
	}
	end := offset + limit
	if end > len(allPayments) {
		end = len(allPayments)
	}
	c.JSON(http.StatusOK, gin.H{"payments": allPayments[offset:end], "total": len(allPayments), "offset": offset, "limit": limit})
}

// ledgerEntryJSON renders a ledger entry exactly as JSON would, so derived
// payment fields can be added without changing the entry's own shape.
func ledgerEntryJSON(e keypolicy.LedgerEntry) gin.H {
	raw, err := json.Marshal(e)
	if err != nil {
		return gin.H{"id": e.ID, "key_id": e.KeyID, "type": e.Type, "amount": e.Amount, "created_at": e.CreatedAt}
	}
	var item gin.H
	if err := json.Unmarshal(raw, &item); err != nil {
		return gin.H{"id": e.ID, "key_id": e.KeyID, "type": e.Type, "amount": e.Amount, "created_at": e.CreatedAt}
	}
	return item
}

func (h *Handler) PostKeyPolicyPayment(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		KeyID          string `json:"key_id"`
		Amount         int64  `json:"amount"`
		Tokens         int64  `json:"tokens"`
		VND            int64  `json:"vnd"`
		Reason         string `json:"reason"`
		Note           string `json:"note"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entry, err := manager.Adjust(c.Request.Context(), req.KeyID, keypolicy.AdjustRequest{Kind: "pending", Amount: req.Amount, Tokens: req.Tokens, VND: req.VND, Reason: req.Reason, Actor: "admin", Note: req.Note, IdempotencyKey: req.IdempotencyKey})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"payment": entry})
}

func (h *Handler) SetKeyPolicyPaymentStatus(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		KeyID          string `json:"key_id"`
		Status         string `json:"status"`
		Note           string `json:"note"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entry, err := manager.SetPaymentStatus(c.Request.Context(), req.KeyID, c.Param("id"), keypolicy.PaymentStatus(req.Status), "admin", req.Note, req.IdempotencyKey)
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"payment": entry})
}

func (h *Handler) GetKeyPolicyRate(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rate": manager.GetRate()})
}

func (h *Handler) SetKeyPolicyRate(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		PerToken float64 `json:"per_token"`
		Value    float64 `json:"value"`
		Tokens   int64   `json:"tokens"`
		VND      int64   `json:"vnd"`
		Note     string  `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	perToken := req.PerToken
	if perToken == 0 {
		perToken = req.Value
	}
	if perToken == 0 && req.Tokens > 0 {
		perToken = float64(req.VND) / float64(req.Tokens)
	}
	if perToken <= 0 {
		writeKeyPolicyError(c, keypolicy.ErrInvalid)
		return
	}
	entry, err := manager.SetRate(c.Request.Context(), keypolicy.Rate{PerToken: perToken, Tokens: req.Tokens, VND: req.VND}, "admin", req.Note)
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rate": manager.GetRate(), "entry": entry})
}

func (h *Handler) GetKeyPolicyImageLimits(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"image_limits": manager.GetImageLimits()})
}

func (h *Handler) SetKeyPolicyImageLimits(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	var req struct {
		PerMinute int `json:"per_minute"`
		PerDay    int `json:"per_day"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limits, err := manager.SetImageLimits(c.Request.Context(), keypolicy.ImageLimitConfig{PerMinute: req.PerMinute, PerDay: req.PerDay})
	if err != nil {
		writeKeyPolicyError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"image_limits": limits})
}

func (h *Handler) GetKeyPolicyUsageSummary(c *gin.Context) {
	manager := h.keyPolicies()
	if manager == nil {
		walletDisabled(c)
		return
	}
	window := c.DefaultQuery("window", "all")
	if keyID := strings.TrimSpace(c.Query("key_id")); keyID != "" {
		c.JSON(http.StatusOK, gin.H{"summary": manager.UsageSummary(keyID, window)})
		return
	}
	summaries := make([]keypolicy.UsageSummary, 0)
	for _, key := range manager.ListKeys() {
		summaries = append(summaries, manager.UsageSummary(key.ID, window))
	}
	c.JSON(http.StatusOK, gin.H{"summaries": summaries})
}

func safeKey(key keypolicy.Key, manager *keypolicy.Manager) gin.H {
	balance, _ := manager.Balance(key.ID)
	available, _ := manager.Available(key.ID)
	summary := manager.UsageSummary(key.ID, "all")
	tokens := manager.TokenTotals(key.ID)
	item := gin.H{"id": key.ID, "owner": key.Owner, "name": key.Name, "enabled": key.Enabled, "preview": key.Preview, "models": key.Models, "balance": balance, "available": available, "status": keyWalletStatus(key, summary), "token_budget": tokens.Budget, "token_available": tokens.Available, "token_used": tokens.Used, "debt": summary.Debt, "created_at": key.CreatedAt, "updated_at": key.UpdatedAt}
	if key.DeletedAt != nil {
		item["deleted_at"] = key.DeletedAt
	}
	if key.ImageLimits != nil {
		item["image_limits"] = key.ImageLimits
	}
	return item
}

// keyWalletStatus derives the wallet-facing key status from the key policy
// and the unresolved-payment state of its ledger. "deleted" and "debt" come
// first: both are terminal/blocking states the UI must surface over pause.
func keyWalletStatus(key keypolicy.Key, summary keypolicy.UsageSummary) string {
	if key.DeletedAt != nil {
		return "deleted"
	}
	if summary.Debt > 0 {
		return "debt"
	}
	if !key.Enabled {
		return "paused"
	}
	return "active"
}

func nonNegativeInt(value string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < 0 {
		return 0
	}
	return parsed
}

func walletDisabled(c *gin.Context) {
	c.JSON(http.StatusNotFound, gin.H{"error": "key policy wallet disabled"})
}

func writeKeyPolicyError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, keypolicy.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, keypolicy.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, keypolicy.ErrInsufficientBalance):
		c.JSON(http.StatusPaymentRequired, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}
