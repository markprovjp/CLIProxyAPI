package keypolicy

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
	internallogging "github.com/router-for-me/CLIProxyAPI/v7/internal/logging"
	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// UsagePlugin settles runtime usage records against the wallet ledger.
type UsagePlugin struct {
	manager *Manager
}

// NewUsagePlugin constructs a usage plugin backed by m.
func NewUsagePlugin(m *Manager) coreusage.Plugin {
	return &UsagePlugin{manager: m}
}

func (p *UsagePlugin) HandleUsage(ctx context.Context, record coreusage.Record) {
	if p == nil || p.manager == nil {
		return
	}
	keyID := policyKeyIDFromContext(ctx)
	requestID := strings.TrimSpace(internallogging.GetRequestID(ctx))
	if keyID == "" || requestID == "" {
		return
	}

	tokens := record.Detail.TotalTokens
	if tokens <= 0 && record.Detail.TokenBreakdown.TotalTokens > 0 {
		tokens = record.Detail.TokenBreakdown.TotalTokens
	}

	_, err := p.manager.SettleUsage(ctx, UsageMeta{
		KeyID:               keyID,
		RequestID:           requestID,
		Model:               strings.TrimSpace(record.Model),
		Provider:            strings.TrimSpace(record.Provider),
		AuthIndex:           strings.TrimSpace(record.AuthIndex),
		ServiceTier:         strings.TrimSpace(record.ServiceTier),
		ResponseServiceTier: strings.TrimSpace(record.ResponseServiceTier),
		TotalTokens:         tokens,
		ImageCount:          record.Detail.ImageCount,
		ImagePreflightCount: ImagePreflightCountFromContext(ctx),
		Failed:              record.Failed,
		Generate:            coreusage.GenerateEnabled(record.Generate),
	})
	if err != nil {
		log.WithError(err).WithField("request_id", requestID).Warn("keypolicy: usage settlement failed")
	}
}

func policyKeyIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return ""
	}
	provider, _ := ginCtx.Get("accessProvider")
	if providerString(provider) != AccessProviderType {
		return ""
	}
	metadata, _ := ginCtx.Get("accessMetadata")
	switch values := metadata.(type) {
	case map[string]string:
		return strings.TrimSpace(values["policy_key_id"])
	case map[string]any:
		if value, ok := values["policy_key_id"].(string); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func providerString(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}
