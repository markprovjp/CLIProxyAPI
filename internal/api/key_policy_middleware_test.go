package api

import (
	"bytes"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers"
)

const legacyKeyPolicyScanWindowBytes = 1 << 20

func TestKeyPolicyImageRequestMatchesCollectionRoutes(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: "/v1/images/generations", want: true},
		{path: "/v1/videos", want: true},
		{path: "/openai/v1/videos", want: true},
		{path: "/openai/v1/videos/video_123/content", want: true},
		{path: "/v1/chat/completions", want: false},
		{path: "/v1/notvideos", want: false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, nil)
			if got := isKeyPolicyImageRequest(c); got != tc.want {
				t.Fatalf("isKeyPolicyImageRequest(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestKeyPolicyMiddlewareAllowsTextGenerationWithoutOutputCap(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/chat/completions", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyMiddlewareNoOutputCapRequiresFallbackBalance(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithBalance(t, nil, 4_096)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/chat/completions", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"unknown-no-cap-model"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s, want 402", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyNumericEstimatesSaturate(t *testing.T) {
	if got := saturatingTokenSum(math.MaxInt64, 1); got != math.MaxInt64 {
		t.Fatalf("saturatingTokenSum(MaxInt64, 1) = %d, want MaxInt64", got)
	}
	if got := estimatedInputTokens(0, math.MaxInt64); got != math.MaxInt64/4+1 {
		t.Fatalf("estimatedInputTokens(MaxInt64 content length) = %d, want ceil(MaxInt64/4)", got)
	}
	body := []byte(`{"max_tokens":9223372036854775808,"n":1e100}`)
	outputTokens, ok := keyPolicyEstimatedOutputTokens(body)
	if !ok || outputTokens != math.MaxInt64 {
		t.Fatalf("keyPolicyEstimatedOutputTokens huge value = (%d, %t), want MaxInt64 true", outputTokens, ok)
	}
	if got := keyPolicyImageCountFromBody(body); got != math.MaxInt64 {
		t.Fatalf("keyPolicyImageCountFromBody huge value = %d, want MaxInt64", got)
	}
}

func TestKeyPolicyMiddlewareImageRequestSkipsTokenReserve(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/images/generations", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(`{"model":"gpt-image-1"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

// TestKeyPolicyMiddlewareImageGenerationWithOutputCapDeniesInsufficientBalance
// verifies the user-visible contract that dedicated wallet image generation
// reserves token credit when the request declares an output cap: with a
// positive balance below the estimated cost, POST /v1/images/generations must
// be denied 402 with insufficient_balance before the handler runs. The
// positive balance proves the denial comes from the monetary reservation,
// not from the zero-balance preflight check, so the reservation happens in
// addition to image preflight.
func TestKeyPolicyMiddlewareImageGenerationWithOutputCapDeniesInsufficientBalance(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithBalance(t, nil, 100)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	handlerHit := false
	router.POST("/v1/images/generations", func(c *gin.Context) {
		handlerHit = true
		c.Status(http.StatusNoContent)
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(`{"model":"gpt-image-1","prompt":"a cat","max_tokens":4096}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)

	if handlerHit {
		t.Fatal("images/generations with a declared output cap and insufficient balance reached the handler")
	}
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), keypolicy.CodeInsufficient) {
		t.Fatalf("status/body = %d %s, want insufficient_balance 402", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyMiddlewareResponsesTextDoesNotConsumeImageQuota(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	limits := keypolicy.ImageLimitConfig{PerMinute: 1}
	if _, err := server.keyPolicyManager.PatchKey(t.Context(), keyID, keypolicy.KeyPatch{ImageLimits: &limits}); err != nil {
		t.Fatalf("set per-key image limit: %v", err)
	}

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	serve := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}

	if rec := serve(`{"model":"gpt-4o","max_output_tokens":10,"input":"hello"}`); rec.Code != http.StatusNoContent {
		t.Fatalf("text responses status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
	explicitImage := `{"model":"gpt-4o","max_output_tokens":10,"input":"draw","tools":[{"type":"image_generation"}]}`
	if rec := serve(explicitImage); rec.Code != http.StatusNoContent {
		t.Fatalf("first explicit image status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
	if rec := serve(explicitImage); rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), keypolicy.CodeImageLimit) {
		t.Fatalf("second explicit image status/body = %d %s, want image_limit 429", rec.Code, rec.Body.String())
	}
}

// TestKeyPolicyMiddlewareNonWalletResponsesImageConsumesGlobalLimit verifies
// the user-visible contract that explicit image generation on non-wallet
// POST /v1/responses traffic consumes the global image safety budget exactly
// like wallet traffic: the first request in the window is allowed, the second
// is denied 429 with the image_limit code, even though no wallet key id is
// bound to the request.
func TestKeyPolicyMiddlewareNonWalletResponsesImageConsumesGlobalLimit(t *testing.T) {
	server, _ := newKeyPolicyMiddlewareTestServer(t)
	if _, err := server.keyPolicyManager.SetImageLimits(t.Context(), keypolicy.ImageLimitConfig{PerMinute: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}

	// No wallet access metadata: the request is plain non-wallet traffic.
	router := gin.New()
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	explicitImage := `{"model":"gpt-4o","max_output_tokens":10,"input":"draw","tools":[{"type":"image_generation"}]}`
	serve := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(explicitImage))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}

	if rec := serve(); rec.Code != http.StatusNoContent {
		t.Fatalf("first explicit image status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
	rec := serve()
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), keypolicy.CodeImageLimit) {
		t.Fatalf("second explicit image status/body = %d %s, want image_limit 429", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyMiddlewareExtractsMultipartModelForAllowlist(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithModels(t, []string{"gpt-image-1"})
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/images/edits", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	body := "--boundary\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\ngpt-image-1\r\n--boundary--\r\n"
	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", strings.NewReader(body))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyMiddlewareExtractsChunkedAndLargeJSONModel(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithModels(t, []string{"gpt-4o"})
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/chat/completions", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	payload := `{"model":"gpt-4o","max_tokens":1,"padding":"` + strings.Repeat("x", legacyKeyPolicyScanWindowBytes+1024) + `"}`
	for _, tc := range []struct {
		name   string
		length int64
	}{
		{name: "large", length: int64(len(payload))},
		{name: "chunked", length: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
			req.ContentLength = tc.length
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestKeyPolicyMiddlewareAllowsLargeJSONBodyWithLateOutputCap(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithModels(t, []string{"gpt-4o"})
	payload := `{"model":"gpt-4o","padding":"` + strings.Repeat("x", legacyKeyPolicyScanWindowBytes) + `","max_output_tokens":4096}`
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/chat/completions", func(c *gin.Context) {
		raw, err := io.ReadAll(c.Request.Body)
		if err != nil {
			t.Errorf("read downstream body: %v", err)
			c.Status(http.StatusInternalServerError)
			return
		}
		if !bytes.Contains(raw, []byte(`"max_output_tokens":4096`)) {
			t.Errorf("downstream body lost late output cap (%d bytes)", len(raw))
			c.Status(http.StatusInternalServerError)
			return
		}
		if len(raw) != len(payload) {
			t.Errorf("downstream body length = %d, want %d", len(raw), len(payload))
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Status(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

// TestKeyPolicyMiddlewareInspectsLateExplicitImageInLargeJSON verifies the
// user-visible contract that an accepted wallet JSON request larger than the
// bounded policy scan window still has its late policy fields inspected:
// when the explicit image_generation tool is declared past the first MiB but
// well below the shared 32 MiB handler cap, the middleware must treat the
// request as explicit (no implicit image suppression, image preflight count
// reserved) instead of inspecting only the window prefix.
func TestKeyPolicyMiddlewareInspectsLateExplicitImageInLargeJSON(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) {
		// The late explicit image declaration must have been inspected by
		// policy: the middleware must not suppress implicit image generation
		// for a request it knows is explicitly requesting images.
		if c.GetBool("keypolicySuppressImplicitImageGeneration") {
			t.Error("late explicit image_generation tool was not inspected: middleware suppressed implicit image generation")
			c.Status(http.StatusInternalServerError)
			return
		}
		if got := keypolicy.ImagePreflightCountFromContext(c.Request.Context()); got != 1 {
			t.Errorf("late explicit image_generation tool was not inspected: image preflight count = %d, want 1", got)
			c.Status(http.StatusInternalServerError)
			return
		}
		// The full body must still reach the handler: the request is below
		// the shared handler cap, so only policy inspection may differ.
		raw, err := io.ReadAll(c.Request.Body)
		if err != nil {
			t.Errorf("read downstream body: %v", err)
			c.Status(http.StatusInternalServerError)
			return
		}
		if !bytes.Contains(raw, []byte(`"tools":[{"type":"image_generation"}]`)) {
			t.Error("downstream body lost the late explicit image declaration")
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Status(http.StatusNoContent)
	})

	// The explicit image declaration must sit past the legacy bounded scan
	// window (1 MiB) but far below the shared handler cap, so the test keeps
	// proving late-field inspection even when the production window constant
	// is raised to the full handler cap.
	payload := `{"model":"gpt-4o","max_output_tokens":10,"padding":"` + strings.Repeat("x", legacyKeyPolicyScanWindowBytes) + `","tools":[{"type":"image_generation"}]}`
	if int64(len(payload)) >= handlers.MaxRequestBodyBytes {
		t.Fatalf("test payload %d bytes must stay below the shared %d byte handler cap", len(payload), handlers.MaxRequestBodyBytes)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(payload))
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

func TestKeyPolicyMiddlewareParsesZstdJSONBody(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServerWithModels(t, []string{"gpt-4o"})
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	payload := []byte(`{"model":"gpt-4o","max_tokens":10}`)
	router.POST("/v1/chat/completions", func(c *gin.Context) {
		rawJSON, errRead := handlers.ReadRequestBody(c)
		if errRead != nil {
			t.Errorf("ReadRequestBody after middleware: %v", errRead)
			c.Status(http.StatusInternalServerError)
			return
		}
		if !bytes.Equal(rawJSON, payload) {
			t.Errorf("ReadRequestBody after middleware = %q, want %q", rawJSON, payload)
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Status(http.StatusNoContent)
	})

	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	_, _ = encoder.Write(payload)
	if err := encoder.Close(); err != nil {
		t.Fatalf("Close encoder: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(compressed.Bytes()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "zstd")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

// TestDecodeSmallPolicyBodyRejectsLargeWindowZstdFrame pins the middleware
// zstd caps: a valid frame may declare a 512 MiB window (the library default
// limit) which the decoder would allocate up front. The middleware must
// refuse such frames for its capped scan instead of allocating that window.
func TestDecodeSmallPolicyBodyRejectsLargeWindowZstdFrame(t *testing.T) {
	// Magic, FHD (no FCS/single-segment/checksum/dict), window descriptor
	// with windowLog 29 (512 MiB), one final raw block holding "A".
	frame := []byte{0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x98, 0x09, 0x00, 0x00, 0x41}

	if _, err := decodeSmallPolicyBody(frame, "zstd"); err == nil || !strings.Contains(err.Error(), "zstd") {
		t.Fatalf("decodeSmallPolicyBody error = %v, want large-window zstd frame rejected", err)
	}
}

func newKeyPolicyMiddlewareTestServer(t *testing.T) (*Server, string) {
	return newKeyPolicyMiddlewareTestServerWithModels(t, nil)
}

func newKeyPolicyMiddlewareTestServerWithModels(t *testing.T, models []string) (*Server, string) {
	return newKeyPolicyMiddlewareTestServerWithBalance(t, models, 1_000_000)
}

func newKeyPolicyMiddlewareTestServerWithBalance(t *testing.T, models []string, balance int64) (*Server, string) {
	t.Helper()
	manager, err := keypolicy.NewManager(filepath.Join(t.TempDir(), "state.json"), keypolicy.WithSecret([]byte("unit-test-secret-0123456789abcdef")))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := manager.Load(t.Context()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, key, err := manager.GenerateKey(t.Context(), keypolicy.CreateKeyRequest{Owner: "owner", Models: models})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := manager.Adjust(t.Context(), key.ID, keypolicy.AdjustRequest{Kind: "add", Amount: balance, IdempotencyKey: "balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := manager.SetRate(t.Context(), keypolicy.Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	return &Server{keyPolicyManager: manager}, key.ID
}

func TestKeyPolicyMiddlewareReleasesReservationsOnHandlerError(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	limits := keypolicy.ImageLimitConfig{PerDay: 1}
	if _, err := server.keyPolicyManager.PatchKey(t.Context(), keyID, keypolicy.KeyPatch{ImageLimits: &limits}); err != nil {
		t.Fatalf("PatchKey image limits: %v", err)
	}
	if _, err := server.keyPolicyManager.SetImageLimits(t.Context(), keypolicy.ImageLimitConfig{PerDay: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) { c.JSON(http.StatusBadRequest, gin.H{"error": "bad"}) })
	body := `{"model":"gpt-4o","max_output_tokens":10,"input":"draw","tools":[{"type":"image_generation"}]}`
	serve := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := serve(); rec.Code != http.StatusBadRequest {
		t.Fatalf("first status = %d body=%s, want handler 400", rec.Code, rec.Body.String())
	}
	if rec := serve(); rec.Code != http.StatusBadRequest {
		t.Fatalf("second status = %d body=%s, want handler 400 after image release", rec.Code, rec.Body.String())
	}
	if available, err := server.keyPolicyManager.Available(keyID); err != nil || available != 1_000_000 {
		t.Fatalf("available after handler errors = %d err=%v, want full balance", available, err)
	}
}

func TestKeyPolicyMiddlewarePerKeyImageLimitReturns429(t *testing.T) {
	server, keyID := newKeyPolicyMiddlewareTestServer(t)
	limits := keypolicy.ImageLimitConfig{PerMinute: 1}
	if _, err := server.keyPolicyManager.PatchKey(t.Context(), keyID, keypolicy.KeyPatch{ImageLimits: &limits}); err != nil {
		t.Fatalf("set per-key image limit: %v", err)
	}

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("accessProvider", keypolicy.AccessProviderType)
		c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
	})
	router.Use(server.keyPolicyMiddleware())
	router.POST("/v1/images/generations", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	body := `{"model":"gpt-image-1"}`
	serve := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}

	// First image request within the minute is allowed and consumes the
	// per-key per-minute budget; the second is blocked with image_limit 429.
	if rec := serve(); rec.Code != http.StatusNoContent {
		t.Fatalf("first image request status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
	rec := serve()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second image request status = %d body=%s, want 429", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), keypolicy.CodeImageLimit) {
		t.Fatalf("second image request body = %s, want code %q", rec.Body.String(), keypolicy.CodeImageLimit)
	}
}
