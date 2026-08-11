package openai

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
)

// SetKeyPolicyManager attaches the wallet key policy manager used to enforce
// per-event policy on /v1/responses websocket connections. When the manager
// is nil (wallet disabled), enforcement is skipped and the previous behavior
// is preserved. Non-wallet connections still reserve against the manager's
// global image safety budget for explicit image events.
func (h *OpenAIResponsesAPIHandler) SetKeyPolicyManager(manager *keypolicy.Manager) {
	if h == nil {
		return
	}
	h.keyPolicyManager = manager
}

// responsesWebsocketPolicyKeyID returns the wallet key id bound to the
// connection, or "" when the request is not wallet-authenticated. It mirrors
// the access metadata pattern used by the key policy middleware and the
// keypolicy usage plugin.
func responsesWebsocketPolicyKeyID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	provider, _ := c.Get("accessProvider")
	providerText, _ := provider.(string)
	if strings.TrimSpace(providerText) != keypolicy.AccessProviderType {
		return ""
	}
	metadata, _ := c.Get("accessMetadata")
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

func responsesWebsocketEstimatedTokens(payload []byte, model string) int64 {
	var outputTokens int64
	for _, path := range []string{"max_output_tokens", "max_tokens", "max_completion_tokens"} {
		if value := responsesWebsocketPositiveInt(gjson.GetBytes(payload, path)); value > 0 {
			outputTokens = value
			break
		}
	}
	if outputTokens <= 0 {
		outputTokens = responsesWebsocketMissingOutputTokenReserve(model)
	}
	return responsesWebsocketSaturatingTokenSum(outputTokens, responsesWebsocketEstimatedInputTokens(payload))
}

func responsesWebsocketEstimatedInputTokens(payload []byte) int64 {
	bytes := int64(len(payload))
	if bytes <= 0 {
		return 0
	}
	tokens := bytes / 4
	if bytes%4 != 0 {
		tokens++
	}
	return tokens
}

func responsesWebsocketSaturatingTokenSum(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func responsesWebsocketPositiveInt(value gjson.Result) int64 {
	if !value.Exists() {
		return 0
	}
	raw := strings.TrimSpace(value.Raw)
	if value.Type == gjson.String {
		raw = strings.TrimSpace(value.String())
	}
	if raw == "" {
		return 0
	}
	if parsed, err := strconv.ParseInt(raw, 10, 64); parsed > 0 {
		return parsed
	} else if err == nil {
		return 0
	}
	if parsed, err := strconv.ParseFloat(raw, 64); err == nil || math.IsInf(parsed, 0) {
		return responsesWebsocketPositiveFloat(parsed)
	}
	return 0
}

func responsesWebsocketPositiveFloat(value float64) int64 {
	if value <= 0 {
		return 0
	}
	if math.IsNaN(value) || value >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(value)
}

func responsesWebsocketMissingOutputTokenReserve(model string) int64 {
	if info := registry.LookupModelInfo(model); info != nil && info.MaxCompletionTokens > 0 {
		return int64(info.MaxCompletionTokens)
	}
	if slash := strings.LastIndexByte(model, '/'); slash >= 0 && slash+1 < len(model) {
		if info := registry.LookupModelInfo(model[slash+1:]); info != nil && info.MaxCompletionTokens > 0 {
			return int64(info.MaxCompletionTokens)
		}
	}
	return int64(registry.DefaultClaudeMaxOutputTokens)
}

func responsesWebsocketServiceTier(payload []byte) string {
	if value := strings.TrimSpace(gjson.GetBytes(payload, "service_tier").String()); value != "" {
		return value
	}
	if strings.EqualFold(strings.TrimSpace(gjson.GetBytes(payload, "speed").String()), "fast") {
		return "priority"
	}
	return ""
}

// enforceResponsesWebsocketKeyPolicy evaluates one normalized websocket event
// against the wallet key policy and reserves estimated credits before any
// upstream execution, mirroring the HTTP key policy middleware. It returns a
// fresh per-event request id that the caller must attach to the execution
// context so usage settlement stays per event instead of collapsing across
// the connection, together with the per-event image preflight outcome: how
// many image attempts were reserved (derived from n/request.n, minimum 1 for
// explicit image events, 0 otherwise) and whether implicit image_generation
// tool injection must be suppressed. The caller binds both values to the
// immutable per-event execution context before running the event. A non-nil
// error message means the event was denied and must not execute upstream.
//
// When no wallet key is bound (empty keyID), only the global image safety
// budget is enforced: explicit image events reserve against the manager's
// global image limits and are denied with the same structured image-limit
// error, while no per-event request id is created and no tokens are reserved.
// The returned imagePreflightCount remains available to refund the daily
// reservation if forwarding fails.
func (h *OpenAIResponsesAPIHandler) enforceResponsesWebsocketKeyPolicy(c *gin.Context, requestJSON []byte, modelName string, keyID string) (eventRequestID string, imagePreflightCount int64, suppressImplicitImage bool, errMsg *interfaces.ErrorMessage) {
	if h == nil || h.keyPolicyManager == nil {
		return "", 0, false, nil
	}
	requestCtx := context.Background()
	if c != nil && c.Request != nil {
		requestCtx = c.Request.Context()
	}
	explicitImageRequest := keypolicy.ExplicitImageGenerationRequested(requestJSON)
	if explicitImageRequest {
		imagePreflightCount = responsesWebsocketRequestedImageCount(requestJSON)
	}
	if strings.TrimSpace(keyID) == "" {
		if explicitImageRequest {
			if dec := h.keyPolicyManager.ReserveImages(requestCtx, "", imagePreflightCount); !dec.Allowed {
				log.Infof("responses websocket: key policy denied global image code=%s", dec.Code)
				return "", 0, false, responsesWebsocketKeyPolicyErrorMessage(dec)
			}
		}
		return "", imagePreflightCount, false, nil
	}
	suppressImplicitImage = !explicitImageRequest
	// Gin fields keep direct helper reads working (the context helpers fall
	// back to them); execution and usage settlement always use the per-event
	// values the caller binds to cliCtx, which take precedence over this
	// connection-scoped fallback.
	if c != nil {
		c.Set("keypolicyImagePreflightCount", imagePreflightCount)
		c.Set("keypolicySuppressImplicitImageGeneration", suppressImplicitImage)
	}
	eventRequestID = uuid.NewString()
	meta := keypolicy.RequestMeta{
		KeyID:       keyID,
		RequestID:   eventRequestID,
		Path:        responsesWebsocketPolicyPath(c),
		Method:      http.MethodPost,
		Model:       modelName,
		ServiceTier: responsesWebsocketServiceTier(requestJSON),
		Generate:    true,
	}
	if dec := h.keyPolicyManager.Evaluate(meta); !dec.Allowed {
		log.Infof("responses websocket: key policy denied key=%s model=%q code=%s", keyID, modelName, dec.Code)
		return "", 0, false, responsesWebsocketKeyPolicyErrorMessage(dec)
	}
	estimatedTokens := responsesWebsocketEstimatedTokens(requestJSON, modelName)
	_, dec := h.keyPolicyManager.Reserve(requestCtx, meta, estimatedTokens)
	if !dec.Allowed {
		log.Infof("responses websocket: key policy denied key=%s model=%q code=%s", keyID, modelName, dec.Code)
		return "", 0, false, responsesWebsocketKeyPolicyErrorMessage(dec)
	}
	if explicitImageRequest {
		// Reserve the full requested image count up front; a count above the
		// key's image limit is denied here, before any upstream execution.
		// The denied event's token reservation is released immediately so it
		// holds no estimated credits.
		if dec := h.keyPolicyManager.ReserveImagesForRequest(requestCtx, keyID, eventRequestID, imagePreflightCount); !dec.Allowed {
			if _, err := h.keyPolicyManager.SettleUsage(requestCtx, keypolicy.UsageMeta{KeyID: keyID, RequestID: eventRequestID, Generate: true, Failed: true}); err != nil {
				log.WithError(err).WithField("request_id", eventRequestID).Warn("responses websocket: key policy reservation release failed")
				return "", 0, false, responsesWebsocketKeyPolicyErrorMessage(keypolicy.Decision{StatusCode: http.StatusInternalServerError, Code: keypolicy.CodeImageLimit, Message: "failed to release token reservation", KeyID: keyID})
			}
			log.Infof("responses websocket: key policy denied key=%s model=%q code=%s", keyID, modelName, dec.Code)
			return "", 0, false, responsesWebsocketKeyPolicyErrorMessage(dec)
		}
	}
	return eventRequestID, imagePreflightCount, suppressImplicitImage, nil
}

// responsesWebsocketRequestedImageCount derives how many image attempts an
// explicit image_generation event requests, from the top-level n or request.n
// field with a default/minimum of one. Only explicit image events call this;
// text events reserve no image capacity and report a preflight count of zero.
func responsesWebsocketRequestedImageCount(payload []byte) int64 {
	for _, path := range []string{"n", "request.n"} {
		if value := responsesWebsocketPositiveInt(gjson.GetBytes(payload, path)); value > 1 {
			return value
		}
	}
	return 1
}

func responsesWebsocketPolicyPath(c *gin.Context) string {
	if c == nil || c.Request == nil || c.Request.URL == nil || strings.TrimSpace(c.Request.URL.Path) == "" {
		return "/v1/responses"
	}
	return c.Request.URL.Path
}

// responsesWebsocketKeyPolicyErrorMessage builds the per-event error payload
// for a denied event. The code and message mirror the HTTP middleware's
// denial body so wallet clients see the same policy reasons.
func responsesWebsocketKeyPolicyErrorMessage(dec keypolicy.Decision) *interfaces.ErrorMessage {
	status := dec.StatusCode
	if status == 0 {
		status = http.StatusForbidden
	}
	message := strings.TrimSpace(dec.Message)
	if message == "" {
		message = dec.Code
	}
	raw := `{"error":{"code":` + strconv.Quote(dec.Code) + `,"message":` + strconv.Quote(message) + `}}`
	return &interfaces.ErrorMessage{
		StatusCode: status,
		Error:      errors.New(raw),
	}
}

// releaseResponsesWebsocketKeyPolicyReservation releases the per-event
// reservation when an event failed before the usage pipeline could settle it.
// Wallet reservations settle by request id; anonymous image reservations use
// their preflight count because they have no wallet request id.
func (h *OpenAIResponsesAPIHandler) releaseResponsesWebsocketKeyPolicyReservation(keyID, eventRequestID string, imagePreflightCount int64) {
	if h == nil || h.keyPolicyManager == nil {
		return
	}
	if strings.TrimSpace(keyID) == "" {
		if imagePreflightCount <= 0 {
			return
		}
		if err := h.keyPolicyManager.ReleaseImages(context.Background(), "", imagePreflightCount); err != nil {
			log.WithError(err).WithField("image_count", imagePreflightCount).Warn("responses websocket: anonymous image release failed")
		}
		return
	}
	if strings.TrimSpace(eventRequestID) == "" {
		return
	}
	if _, err := h.keyPolicyManager.SettleUsage(context.Background(), keypolicy.UsageMeta{
		KeyID: keyID, RequestID: eventRequestID, Generate: true, Failed: true,
	}); err != nil {
		log.WithError(err).WithField("request_id", eventRequestID).Warn("responses websocket: key policy reservation release failed")
	}
}
