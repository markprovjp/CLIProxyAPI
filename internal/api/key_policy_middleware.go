package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
)

// maxKeyPolicyBodyBytes is the policy inspection window. It matches the
// shared handler request-body cap so every request the handlers accept is
// fully inspected: policy fields declared beyond the old 1 MiB scan window
// (e.g. a late explicit image_generation tool) are still honored. Raw and
// decoded reads stay bounded at this cap.
const maxKeyPolicyBodyBytes int64 = handlers.MaxRequestBodyBytes

// fallbackMissingOutputTokens is used when clients omit an output cap or place
// it beyond the bounded scan window. It must be conservative: Reserve only
// gates estimated cost, while settlement later bills actual usage.
const fallbackMissingOutputTokens int64 = int64(registry.DefaultClaudeMaxOutputTokens)

func (s *Server) keyPolicyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		manager := s.keyPolicyManager
		if manager == nil {
			c.Next()
			return
		}
		generationRequest := isKeyPolicyGenerationRequest(c)
		imageRequest := isKeyPolicyImageRequest(c)
		keyID := keyPolicyIDFromGin(c)
		imageCount := int64(1)
		explicitImageRequest := imageRequest
		imageReserved := false
		var tokenRequestID string

		if keyID == "" {
			// Non-wallet traffic still consumes the global image safety
			// budget: path-based image endpoints reserve by default, and
			// generation requests that explicitly declare image intent in
			// the body (e.g. the Responses API image_generation tool) are
			// inspected the same way. Plain non-wallet text traffic is left
			// untouched.
			if generationRequest {
				explicitImage := imageRequest
				if !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "multipart/") {
					if body := readSmallJSONBody(c); len(body) > 0 {
						imageCount = keyPolicyImageCountFromBody(body)
						explicitImage = explicitImage || keypolicy.ExplicitImageGenerationRequested(body)
					}
				}
				if explicitImage {
					if dec := manager.ReserveImages(c.Request.Context(), "", imageCount); !dec.Allowed {
						abortKeyPolicy(c, dec)
						return
					}
					imageReserved = true
				}
			}
			c.Next()
			if imageReserved && c.Writer.Status() >= http.StatusBadRequest {
				if err := manager.ReleaseImages(c.Request.Context(), "", imageCount); err != nil {
					log.WithError(err).Warn("keypolicy: failed to release anonymous image reservation")
				}
			}
			return
		}

		meta := keypolicy.RequestMeta{
			KeyID:     keyID,
			RequestID: logging.GetGinRequestID(c),
			Path:      requestPath(c),
			Method:    c.Request.Method,
			Generate:  generationRequest,
		}
		tokenRequestID = meta.RequestID
		estimatedTokens := int64(0)
		hasOutputCap := false
		var body []byte
		if strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "multipart/") {
			_ = c.Request.ParseMultipartForm(maxKeyPolicyBodyBytes)
			meta.Model = strings.TrimSpace(c.Request.FormValue("model"))
			imageCount = keyPolicyImageCountFromText(c.Request.FormValue("n"))
			explicitImageRequest = imageRequest
			if c.Request.MultipartForm != nil {
				defer func() { _ = c.Request.MultipartForm.RemoveAll() }()
			}
		} else if body = readSmallJSONBody(c); len(body) > 0 {
			meta.Model = keyPolicyBodyString(body, "model", "request.model")
			meta.ServiceTier = keyPolicyBodyString(body, "service_tier", "serviceTier", "request.service_tier", "request.serviceTier")
			imageCount = keyPolicyImageCountFromBody(body)
			explicitImageRequest = explicitImageRequest || keypolicy.ExplicitImageGenerationRequested(body)
			if meta.ServiceTier == "" && strings.EqualFold(keyPolicyBodyString(body, "speed", "request.speed"), "fast") {
				meta.ServiceTier = "priority"
			}
			outputTokens, ok := keyPolicyEstimatedOutputTokens(body)
			hasOutputCap = ok
			if hasOutputCap {
				estimatedTokens = saturatingTokenSum(outputTokens, estimatedInputTokens(len(body), c.Request.ContentLength))
			}
		}
		if meta.Model == "" {
			meta.Model = keyPolicyModelFromPath(c)
		}

		if !explicitImageRequest {
			if c.Request != nil {
				c.Request = c.Request.WithContext(keypolicy.WithSuppressImplicitImageGeneration(c.Request.Context(), true))
			}
			c.Set("keypolicySuppressImplicitImageGeneration", true)
		}

		if !meta.Generate {
			dec := manager.Evaluate(meta)
			if !dec.Allowed {
				abortKeyPolicy(c, dec)
				return
			}
			c.Next()
			return
		}
		if isKeyPolicyUnbillableRequest(c) {
			if dec := manager.Evaluate(meta); !dec.Allowed {
				abortKeyPolicy(c, dec)
				return
			}
			c.Next()
			return
		}

		if !hasOutputCap {
			// Output cap is missing or hid beyond the bounded scan window.
			// Reserve input tokens plus a default output ceiling instead of
			// rejecting; actual usage settles the reservation later.
			estimatedTokens = saturatingTokenSum(estimatedInputTokens(len(body), c.Request.ContentLength), missingOutputTokenReserve(meta.Model))
		}

		tokenEntry, dec := manager.Reserve(c.Request.Context(), meta, estimatedTokens)
		if !dec.Allowed {
			abortKeyPolicy(c, dec)
			return
		}
		tokenRequestID = tokenEntry.RequestID
		if explicitImageRequest {
			if dec := manager.ReserveImagesForRequest(c.Request.Context(), keyID, tokenEntry.RequestID, imageCount); !dec.Allowed {
				if _, err := manager.SettleUsage(c.Request.Context(), keypolicy.UsageMeta{KeyID: keyID, RequestID: tokenEntry.RequestID, Failed: true, Generate: true}); err != nil {
					c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "key_policy_release_failed", "message": "failed to release token reservation"})
					return
				}
				abortKeyPolicy(c, dec)
				return
			}
			if c.Request != nil {
				c.Request = c.Request.WithContext(keypolicy.WithImagePreflightCount(c.Request.Context(), imageCount))
			}
			c.Set("keypolicyImagePreflightCount", imageCount)
		}
		c.Next()
		if c.Writer.Status() >= http.StatusBadRequest {
			if _, err := manager.SettleUsage(c.Request.Context(), keypolicy.UsageMeta{KeyID: keyID, RequestID: tokenRequestID, Failed: true, Generate: true}); err != nil {
				log.WithError(err).WithFields(log.Fields{"key_id": keyID, "request_id": tokenRequestID}).Warn("keypolicy: failed to release token reservation after handler failure")
			}
		}
	}
}

func keyPolicyIDFromGin(c *gin.Context) string {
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

func requestPath(c *gin.Context) string {
	if c == nil || c.Request == nil || c.Request.URL == nil {
		return ""
	}
	return c.Request.URL.Path
}

func isKeyPolicyImageRequest(c *gin.Context) bool {
	path := strings.ToLower(strings.Trim(requestPath(c), "/"))
	for _, part := range strings.Split(path, "/") {
		switch part {
		case "images", "videos":
			return true
		}
	}
	return false
}

func isKeyPolicyGenerationRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.Method != http.MethodPost {
		return false
	}
	path := strings.ToLower(requestPath(c))
	if strings.Contains(path, "count_tokens") || strings.Contains(path, "counttokens") {
		return false
	}
	return true
}

func isKeyPolicyUnbillableRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.Method != http.MethodPost {
		return false
	}
	path := strings.ToLower(requestPath(c))
	return strings.HasSuffix(path, "/live") || strings.HasSuffix(path, "/realtime/calls")
}

func keyPolicyModelFromPath(c *gin.Context) string {
	path := requestPath(c)
	idx := strings.Index(path, "/models/")
	if idx < 0 {
		return ""
	}
	model := path[idx+len("/models/"):]
	if slash := strings.IndexByte(model, '/'); slash >= 0 {
		model = model[:slash]
	}
	if colon := strings.IndexByte(model, ':'); colon >= 0 {
		model = model[:colon]
	}
	return strings.TrimSpace(model)
}

func readSmallJSONBody(c *gin.Context) []byte {
	if c == nil || c.Request == nil || c.Request.Body == nil || c.Request.Body == http.NoBody {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxKeyPolicyBodyBytes+1))
	if err != nil {
		return nil
	}
	if int64(len(raw)) > maxKeyPolicyBodyBytes {
		c.Request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), c.Request.Body))
		return raw[:maxKeyPolicyBodyBytes]
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	body, err := decodeSmallPolicyBody(raw, c.Request.Header.Get("Content-Encoding"))
	if err != nil {
		if json.Valid(raw) {
			return raw
		}
		return nil
	}
	if int64(len(body)) > maxKeyPolicyBodyBytes {
		return body[:maxKeyPolicyBodyBytes]
	}
	return body
}

func decodeSmallPolicyBody(raw []byte, encoding string) ([]byte, error) {
	body := raw
	parts := strings.Split(encoding, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		switch enc := strings.ToLower(strings.TrimSpace(parts[i])); enc {
		case "", "identity":
			continue
		case "zstd":
			decoder, err := zstd.NewReader(
				bytes.NewReader(body),
				// The middleware only peeks for estimation: refuse hostile
				// frames that declare windows larger than its own scan cap
				// (a 512 MiB window must not be allocated for the shared
				// request-body cap). Memory stays bounded at the same cap so
				// legitimately large decoded bodies still get truncated
				// estimation instead of a decode failure.
				zstd.WithDecoderMaxWindow(uint64(maxKeyPolicyBodyBytes)),
				zstd.WithDecoderMaxMemory(uint64(handlers.MaxRequestBodyBytes)),
			)
			if err != nil {
				return nil, fmt.Errorf("failed to create zstd request decoder: %w", err)
			}
			decoded, err := io.ReadAll(io.LimitReader(decoder, maxKeyPolicyBodyBytes+1))
			decoder.Close()
			if err != nil {
				return nil, fmt.Errorf("failed to decode zstd request body: %w", err)
			}
			body = decoded
		default:
			return nil, fmt.Errorf("unsupported request content encoding: %s", enc)
		}
	}
	return body, nil
}

func keyPolicyEstimatedOutputTokens(body []byte) (int64, bool) {
	var outputTokens int64
	for _, path := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens", "generation_config.max_output_tokens", "generationConfig.maxOutputTokens", "request.generationConfig.maxOutputTokens"} {
		if value := keyPolicyBodyNumber(body, path); value > 0 {
			outputTokens = value
			break
		}
	}
	if outputTokens <= 0 {
		return 0, false
	}
	return outputTokens, true
}

func keyPolicyImageCountFromBody(body []byte) int64 {
	for _, path := range []string{"n", "request.n"} {
		if count := keyPolicyBodyNumber(body, path); count > 0 {
			return count
		}
	}
	return 1
}

func keyPolicyImageCountFromText(raw string) int64 {
	if count := keyPolicyPositiveInt(strings.TrimSpace(raw)); count > 0 {
		return count
	}
	return 1
}

func estimatedInputTokens(readBytes int, contentLength int64) int64 {
	bytes := int64(readBytes)
	if contentLength > bytes {
		bytes = contentLength
	}
	if bytes <= 0 {
		return 0
	}
	tokens := bytes / 4
	if bytes%4 != 0 {
		tokens++
	}
	return tokens
}

func saturatingTokenSum(a, b int64) int64 {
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

func keyPolicyPositiveInt(raw string) int64 {
	if raw == "" {
		return 0
	}
	if parsed, err := strconv.ParseInt(raw, 10, 64); parsed > 0 {
		return parsed
	} else if err == nil {
		return 0
	}
	if parsed, err := strconv.ParseFloat(raw, 64); err == nil || math.IsInf(parsed, 0) {
		return keyPolicyPositiveFloat(parsed)
	}
	return 0
}

func keyPolicyPositiveFloat(value float64) int64 {
	if value <= 0 {
		return 0
	}
	if math.IsNaN(value) || value >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(value)
}

func missingOutputTokenReserve(model string) int64 {
	if info := registry.LookupModelInfo(model); info != nil && info.MaxCompletionTokens > 0 {
		return int64(info.MaxCompletionTokens)
	}
	if slash := strings.LastIndexByte(model, '/'); slash >= 0 && slash+1 < len(model) {
		if info := registry.LookupModelInfo(model[slash+1:]); info != nil && info.MaxCompletionTokens > 0 {
			return int64(info.MaxCompletionTokens)
		}
	}
	return fallbackMissingOutputTokens
}

func keyPolicyBodyString(body []byte, paths ...string) string {
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		for _, path := range paths {
			value := gjson.GetBytes(body, path)
			if value.Exists() && value.Type == gjson.String {
				if text := strings.TrimSpace(value.String()); text != "" {
					return text
				}
			}
		}
		return ""
	}
	for _, path := range paths {
		if value, ok := lookupJSONPath(root, path).(string); ok {
			if text := strings.TrimSpace(value); text != "" {
				return text
			}
		}
	}
	return ""
}

func keyPolicyBodyNumber(body []byte, path string) int64 {
	var root any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err == nil {
		switch value := lookupJSONPath(root, path).(type) {
		case json.Number:
			return keyPolicyPositiveInt(value.String())
		case float64:
			return keyPolicyPositiveFloat(value)
		case int64:
			if value > 0 {
				return value
			}
		}
		return 0
	}
	value := gjson.GetBytes(body, path)
	if value.Exists() {
		return keyPolicyPositiveInt(value.Raw)
	}
	return 0
}

func lookupJSONPath(root any, path string) any {
	current := root
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[part]
	}
	return current
}

func abortKeyPolicy(c *gin.Context, dec keypolicy.Decision) {
	status := dec.StatusCode
	if status == 0 {
		status = http.StatusForbidden
	}
	c.AbortWithStatusJSON(status, gin.H{"error": dec.Code, "message": dec.Message})
}
