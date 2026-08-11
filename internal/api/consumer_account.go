package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/managementasset"
	log "github.com/sirupsen/logrus"
)

// serveAccountPage serves the customer usage page at /account.html. Caddy
// rewrites /usage to /account.html, so this path is the canonical entry.
// A locally mounted account.html next to the other static assets overrides
// the embedded copy; otherwise the embedded production page is served.
func (s *Server) serveAccountPage(c *gin.Context) {
	if s == nil || s.cfg == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}

	staticDir := managementasset.StaticDir(s.configFilePath)
	if strings.TrimSpace(staticDir) != "" {
		filePath := filepath.Join(staticDir, "account.html")
		if _, err := os.Stat(filePath); err == nil {
			c.File(filePath)
			return
		} else if !os.IsNotExist(err) {
			log.WithError(err).Error("failed to stat customer usage page asset")
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
	}

	c.Data(http.StatusOK, "text/html; charset=utf-8", managementasset.AccountHTML())
}

// maxConsumerKeyBytes bounds the accepted Bearer token length. Wallet keys
// are far shorter (qrouter_sk_ and legacy cpa_ forms), so 512 bytes rejects
// oversized tokens before any digest work while staying fully
// backward-compatible.
const maxConsumerKeyBytes = 512

// handleConsumerAccount is the customer-facing GET /v0/account endpoint. It
// authenticates the presented wallet key and returns only durable, truthful
// wallet fields. Raw keys, digests, owners, actors, notes, auth indexes, and
// upstream credentials are never serialized; metrics the wallet does not
// track are returned as empty/zero rather than fabricated.
func (s *Server) handleConsumerAccount(c *gin.Context) {
	// The response varies on the presented key and must never be cached or
	// replayed across keys; apply to every status below (503/401/200).
	c.Header("Cache-Control", "no-store")
	c.Header("Vary", "Authorization")

	manager := s.keyPolicyManager
	if manager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "service is disabled"})
		return
	}
	rawKey := bearerToken(c.GetHeader("Authorization"))
	if rawKey == "" || len(rawKey) > maxConsumerKeyBytes {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid consumer key"})
		return
	}
	key, ok := manager.Authenticate(rawKey)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid consumer key"})
		return
	}
	c.JSON(http.StatusOK, consumerAccount(key, manager))
}

// bearerToken extracts the token from an RFC 6750 Authorization header.
func bearerToken(header string) string {
	value := strings.TrimSpace(header)
	scheme, token, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// consumerAccount builds the page-facing response from durable wallet state.
func consumerAccount(key keypolicy.Key, manager *keypolicy.Manager) gin.H {
	tokens := manager.TokenTotals(key.ID)
	reserved := max(tokens.Budget-tokens.Used-tokens.Available, 0)
	all := manager.UsageSummary(key.ID, "all")
	today := manager.UsageSummary(key.ID, "today")

	return gin.H{
		"checked_at": time.Now().UTC(),
		"consumer_key": gin.H{
			"id":             key.ID,
			"name":           key.Name,
			"prefix":         key.Preview,
			"status":         consumerKeyStatus(key),
			"allowed_models": key.Models,
			"created_at":     key.CreatedAt,
			"updated_at":     key.UpdatedAt,
			"image_policy":   consumerImagePolicy(key, manager),
		},
		"image_usage": gin.H{},
		"snapshots": gin.H{
			"lifetime": gin.H{
				"limit_tokens":    tokens.Budget,
				"used_tokens":     tokens.Used,
				"reserved_tokens": reserved,
			},
		},
		"requests": gin.H{
			"today": today.Requests,
			"hour":  0,
			"total": all.Requests,
			// failed and success_rate_percent are intentionally absent: the
			// wallet does not track per-request outcomes, so the page renders
			// them as "Chưa đo" instead of a fabricated 0%/0 failures.
		},
		"tokens": gin.H{
			"today":     today.TotalTokens,
			"hour":      0,
			"total":     all.TotalTokens,
			"reserved":  reserved,
			"remaining": tokens.Available,
		},
	}
}

// consumerKeyStatus maps durable key-policy state to the vocabulary the
// customer page renders: active, disabled. Deleted keys never pass
// Authenticate, so a revoked state is unreachable on this endpoint.
func consumerKeyStatus(key keypolicy.Key) string {
	if !key.Enabled {
		return "disabled"
	}
	return "active"
}

// consumerImagePolicy exposes the effective image safety limits for the key
// (per-key override, else global). The wallet has no durable "images
// disabled" switch and no concurrency field; limits of zero mean unenforced,
// so they are reported as-is.
func consumerImagePolicy(key keypolicy.Key, manager *keypolicy.Manager) gin.H {
	limits := manager.GetImageLimits()
	if key.ImageLimits != nil {
		limits = *key.ImageLimits
	}
	return gin.H{
		"enabled":                true,
		"requests_per_minute":    limits.PerMinute,
		"images_per_day":         limits.PerDay,
		"max_images_per_request": keypolicy.MaxImageRequestCount,
	}
}
