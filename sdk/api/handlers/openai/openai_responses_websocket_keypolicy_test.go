package openai

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v7/sdk/config"
	"github.com/tidwall/gjson"
)

// walletUsageEmittingExecutor streams a completed response and publishes a
// usage record so the keypolicy usage plugin settles the event. It also
// captures the image preflight state each event executes with, so tests can
// assert per-event context isolation.
type walletUsageEmittingExecutor struct {
	mu        sync.Mutex
	calls     int
	preflight []int64
	suppress  []bool
}

func (*walletUsageEmittingExecutor) Identifier() string { return "codex" }

func (*walletUsageEmittingExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("not implemented")
}

func (e *walletUsageEmittingExecutor) ExecuteStream(ctx context.Context, _ *coreauth.Auth, req coreexecutor.Request, _ coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	preflightCount := keypolicy.ImagePreflightCountFromContext(ctx)
	suppressImplicit := keypolicy.SuppressImplicitImageGenerationFromContext(ctx)
	e.mu.Lock()
	e.calls++
	e.preflight = append(e.preflight, preflightCount)
	e.suppress = append(e.suppress, suppressImplicit)
	e.mu.Unlock()
	coreusage.PublishRecord(ctx, coreusage.Record{
		Provider:  "codex",
		Model:     req.Model,
		AuthIndex: "wallet-ws-test-idx",
		Detail:    coreusage.Detail{TotalTokens: 100},
		Generate:  coreusage.GenerateFlag(true),
	})
	chunks := make(chan coreexecutor.StreamChunk, 1)
	chunks <- coreexecutor.StreamChunk{Payload: []byte(`{"type":"response.completed","response":{"id":"resp-wallet","output":[]}}`)}
	close(chunks)
	return &coreexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *walletUsageEmittingExecutor) PreflightCounts() []int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]int64(nil), e.preflight...)
}

func (e *walletUsageEmittingExecutor) SuppressFlags() []bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]bool(nil), e.suppress...)
}

func (*walletUsageEmittingExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	return nil, errors.New("not implemented")
}

func (*walletUsageEmittingExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("not implemented")
}

func (*walletUsageEmittingExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

// newWalletPolicyWebsocketRig builds a responses websocket server whose
// connection is authenticated as the wallet key keyID. When keyID is "" the
// router omits the wallet access metadata, simulating non-wallet auth.
func newWalletPolicyWebsocketRig(t *testing.T, manager *keypolicy.Manager, keyID string, executor coreauth.ProviderExecutor) *websocket.Conn {
	t.Helper()
	gin.SetMode(gin.TestMode)

	authManager := coreauth.NewManager(nil, nil, nil)
	authManager.RegisterExecutor(executor)
	auth := &coreauth.Auth{ID: "wallet-ws-test-auth", Provider: "codex", Status: coreauth.StatusActive, ProxyURL: "direct"}
	if _, errRegister := authManager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register auth: %v", errRegister)
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: "gpt-5.4"}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(auth.ID)
	})

	base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, authManager)
	handler := NewOpenAIResponsesAPIHandler(base)
	handler.SetKeyPolicyManager(manager)
	router := gin.New()
	router.GET("/v1/responses/ws", func(c *gin.Context) {
		if keyID != "" {
			c.Set("accessProvider", keypolicy.AccessProviderType)
			c.Set("accessMetadata", map[string]string{"policy_key_id": keyID})
		}
	}, handler.ResponsesWebsocket)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses/ws"
	conn, _, errDial := websocket.DefaultDialer.Dial(wsURL, nil)
	if errDial != nil {
		t.Fatalf("dial websocket: %v", errDial)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func newWalletPolicyManager(t *testing.T) *keypolicy.Manager {
	t.Helper()
	m, err := keypolicy.NewManager(filepath.Join(t.TempDir(), "key-policy-state.json"), keypolicy.WithSecret([]byte("wallet-websocket-test-secret-0123456789")))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

func fundWalletPolicyKey(t *testing.T, m *keypolicy.Manager, keyID string) {
	t.Helper()
	if _, err := m.Adjust(context.Background(), keyID, keypolicy.AdjustRequest{Kind: "add", Amount: 1_000, IdempotencyKey: "wallet-ws-balance-" + keyID}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), keypolicy.Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
}

func TestResponsesWebsocketKeyPolicyTracksExplicitImagePreflight(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:       "owner",
		Name:        "wallet-key",
		Models:      []string{"gpt-5.4"},
		ImageLimits: &keypolicy.ImageLimitConfig{PerMinute: 10, PerDay: 10},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)
	h := &OpenAIResponsesAPIHandler{keyPolicyManager: m}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	textReq := []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":10,"input":[{"role":"user","content":"hello"}]}`)
	if eventID, count, suppress, errMsg := h.enforceResponsesWebsocketKeyPolicy(c, textReq, "gpt-5.4", kp.ID); errMsg != nil || eventID == "" || count != 0 || !suppress {
		t.Fatalf("text event policy = (%q, %d, %t, %+v), want allowed with count 0 and suppression", eventID, count, suppress, errMsg)
	}
	ctx := context.WithValue(context.Background(), "gin", c)
	if got := keypolicy.SuppressImplicitImageGenerationFromContext(ctx); !got {
		t.Fatal("text event did not suppress implicit image generation")
	}
	if got := keypolicy.ImagePreflightCountFromContext(ctx); got != 0 {
		t.Fatalf("text event preflight count = %d, want 0", got)
	}

	explicitReq := []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":10,"input":[{"role":"user","content":"draw"}],"tools":[{"type":"image_generation"}]}`)
	if eventID, count, suppress, errMsg := h.enforceResponsesWebsocketKeyPolicy(c, explicitReq, "gpt-5.4", kp.ID); errMsg != nil || eventID == "" || count != 1 || suppress {
		t.Fatalf("explicit image event policy = (%q, %d, %t, %+v), want allowed with count 1", eventID, count, suppress, errMsg)
	}
	if got := keypolicy.SuppressImplicitImageGenerationFromContext(ctx); got {
		t.Fatal("explicit image event still suppresses implicit image generation")
	}
	if got := keypolicy.ImagePreflightCountFromContext(ctx); got != 1 {
		t.Fatalf("explicit image preflight count = %d, want 1", got)
	}

	// The requested image count is derived from top-level n or request.n,
	// defaulting to a minimum of one.
	multiN := []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":10,"n":3,"input":[],"tools":[{"type":"image_generation"}]}`)
	if eventID, count, _, errMsg := h.enforceResponsesWebsocketKeyPolicy(c, multiN, "gpt-5.4", kp.ID); errMsg != nil || eventID == "" || count != 3 {
		t.Fatalf("n=3 image event policy = (%q, %d, %+v), want allowed with count 3", eventID, count, errMsg)
	}
	multiRequestN := []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":10,"input":[],"request":{"n":2,"tools":[{"type":"image_generation"}]}}`)
	if eventID, count, _, errMsg := h.enforceResponsesWebsocketKeyPolicy(c, multiRequestN, "gpt-5.4", kp.ID); errMsg != nil || eventID == "" || count != 2 {
		t.Fatalf("request.n=2 image event policy = (%q, %d, %+v), want allowed with count 2", eventID, count, errMsg)
	}

	if got := keypolicy.ImagePreflightCountFromContext(context.Background()); got != 0 {
		t.Fatalf("background preflight count = %d, want 0", got)
	}
}

func TestResponsesWebsocketPolicyNumbersSaturate(t *testing.T) {
	payload := []byte(`{"max_output_tokens":9223372036854775808,"n":1e100}`)
	if got := responsesWebsocketEstimatedTokens(payload, "gpt-5.4"); got != math.MaxInt64 {
		t.Fatalf("responsesWebsocketEstimatedTokens huge value = %d, want MaxInt64", got)
	}
	if got := responsesWebsocketRequestedImageCount(payload); got != math.MaxInt64 {
		t.Fatalf("responsesWebsocketRequestedImageCount huge value = %d, want MaxInt64", got)
	}
}

// TestResponsesWebsocketWalletKeyPolicyDeniesUnallowedModel verifies that a
// wallet key cannot execute a model outside its allowlist over websocket: the
// event is rejected before upstream execution, and the connection stays
// usable for allowed events.
func TestResponsesWebsocketWalletKeyPolicyDeniesUnallowedModel(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:  "owner",
		Name:   "wallet-key",
		Models: []string{"gpt-5.4"},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)

	executor := &websocketDirectCaptureExecutor{provider: "codex"}
	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, executor)

	send := func(request string) []byte {
		t.Helper()
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(request)); errWrite != nil {
			t.Fatalf("write websocket request: %v", errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response: %v", errRead)
		}
		return payload
	}

	denied := send(`{"type":"response.create","model":"gpt-5.6","input":[]}`)
	if got := gjson.GetBytes(denied, "type").String(); got != wsEventTypeError {
		t.Fatalf("denied event type = %q, want %q: %s", got, wsEventTypeError, denied)
	}
	if got := gjson.GetBytes(denied, "status").Int(); got != http.StatusForbidden {
		t.Fatalf("denied event status = %d, want %d: %s", got, http.StatusForbidden, denied)
	}
	if got := gjson.GetBytes(denied, "error.code").String(); got != keypolicy.CodeModelNotAllowed {
		t.Fatalf("denied event code = %q, want %q: %s", got, keypolicy.CodeModelNotAllowed, denied)
	}
	if got := len(executor.Payloads()); got != 0 {
		t.Fatalf("executor calls after denied event = %d, want 0 (no upstream execution)", got)
	}

	allowed := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[]}`)
	if got := gjson.GetBytes(allowed, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("allowed event type = %q, want %q: %s", got, wsEventTypeCompleted, allowed)
	}
	if got := len(executor.Payloads()); got != 1 {
		t.Fatalf("executor calls after allowed event = %d, want 1", got)
	}
}

// TestResponsesWebsocketWalletKeyPolicyDeniedEventDoesNotLeakNormalizedState
// verifies that an event rejected by key policy does not become the
// incremental base for the next event on the same connection. Normalization
// (input dedupe/merge) runs before policy enforcement, so a denied event's
// normalized request must be rolled back instead of leaking into the next
// allowed event's upstream payload.
func TestResponsesWebsocketWalletKeyPolicyDeniedEventDoesNotLeakNormalizedState(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:  "owner",
		Name:   "wallet-key",
		Models: []string{"gpt-5.4"},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)

	executor := &websocketDirectCaptureExecutor{provider: "codex"}
	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, executor)

	send := func(request string) []byte {
		t.Helper()
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(request)); errWrite != nil {
			t.Fatalf("write websocket request: %v", errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response: %v", errRead)
		}
		return payload
	}

	first := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[{"role":"user","content":"hello"}]}`)
	if got := gjson.GetBytes(first, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("first event type = %q, want %q: %s", got, wsEventTypeCompleted, first)
	}

	// Denied event carries duplicate input item ids; normalization dedupes
	// them (keeping the last) before policy rejects the model.
	denied := send(`{"type":"response.create","model":"gpt-5.6","input":[{"id":"dup","role":"user","content":"x"},{"id":"dup","role":"user","content":"y"}]}`)
	if got := gjson.GetBytes(denied, "type").String(); got != wsEventTypeError {
		t.Fatalf("denied event type = %q, want %q: %s", got, wsEventTypeError, denied)
	}
	if got := gjson.GetBytes(denied, "error.code").String(); got != keypolicy.CodeModelNotAllowed {
		t.Fatalf("denied event code = %q, want %q: %s", got, keypolicy.CodeModelNotAllowed, denied)
	}

	// The next allowed event must be normalized against the state from the
	// first event only; the denied event's "dup" item must not leak into the
	// upstream payload.
	second := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[{"role":"user","content":"third"}]}`)
	if got := gjson.GetBytes(second, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("second allowed event type = %q, want %q: %s", got, wsEventTypeCompleted, second)
	}

	payloads := executor.Payloads()
	if got := len(payloads); got != 2 {
		t.Fatalf("executor calls = %d, want 2", got)
	}
	inputs := gjson.GetBytes(payloads[1], "input").Array()
	// hello + event-1 response output + third; the denied event's "dup" item
	// must not be among them.
	if got := len(inputs); got != 3 {
		t.Fatalf("second upstream input item count = %d, want 3 (denied event state leaked): %s", got, payloads[1])
	}
	for _, item := range inputs {
		if id := strings.TrimSpace(item.Get("id").String()); id == "dup" {
			t.Fatalf("denied event input item %q leaked into next upstream payload: %s", id, payloads[1])
		}
	}
}

// TestResponsesWebsocketWalletKeySettlesEachEventSeparately verifies that two
// executions on one wallet connection produce two distinct settlements with
// distinct request ids instead of collapsing into one.
func TestResponsesWebsocketWalletKeySettlesEachEventSeparately(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:  "owner",
		Name:   "wallet-key",
		Models: []string{"gpt-5.4"},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)
	coreusage.RegisterNamedPlugin("key-policy-ws-test", keypolicy.NewUsagePlugin(m))

	executor := &walletUsageEmittingExecutor{}
	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, executor)

	for i := range 2 {
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[]}`)); errWrite != nil {
			t.Fatalf("write websocket request %d: %v", i+1, errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response %d: %v", i+1, errRead)
		}
		if got := gjson.GetBytes(payload, "type").String(); got != wsEventTypeCompleted {
			t.Fatalf("response %d type = %q, want %q: %s", i+1, got, wsEventTypeCompleted, payload)
		}
	}

	// Settlement is delivered through the async usage queue; poll the ledger.
	deadline := time.Now().Add(5 * time.Second)
	var spends []keypolicy.LedgerEntry
	for {
		for _, entry := range m.Ledger(kp.ID) {
			if entry.Type == keypolicy.EntrySpend {
				spends = append(spends, entry)
			}
		}
		if len(spends) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ledger spend entries = %d, want 2 (settlement collapsed or missing)", len(spends))
		}
		spends = nil
		time.Sleep(10 * time.Millisecond)
	}
	if spends[0].RequestID == spends[1].RequestID {
		t.Fatalf("two executions settled with the same request id %q", spends[0].RequestID)
	}
	if strings.TrimSpace(spends[0].RequestID) == "" || strings.TrimSpace(spends[1].RequestID) == "" {
		t.Fatalf("settled request ids must be non-empty: %+v %+v", spends[0], spends[1])
	}

	// No estimated credits may remain reserved after both events settled.
	balance, errBalance := m.Balance(kp.ID)
	if errBalance != nil {
		t.Fatalf("Balance: %v", errBalance)
	}
	available, errAvailable := m.Available(kp.ID)
	if errAvailable != nil {
		t.Fatalf("Available: %v", errAvailable)
	}
	if available != balance {
		t.Fatalf("Available = %d, Balance = %d; reservation leaked", available, balance)
	}
}

// TestResponsesWebsocketKeyPolicySkipsNonWalletConnections verifies that a
// connection without wallet access metadata keeps the previous behavior even
// when a key policy manager is configured.
func TestResponsesWebsocketKeyPolicySkipsNonWalletConnections(t *testing.T) {
	m := newWalletPolicyManager(t)
	executor := &websocketDirectCaptureExecutor{provider: "codex"}
	conn := newWalletPolicyWebsocketRig(t, m, "", executor)

	if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.4","input":[]}`)); errWrite != nil {
		t.Fatalf("write websocket request: %v", errWrite)
	}
	_, payload, errRead := conn.ReadMessage()
	if errRead != nil {
		t.Fatalf("read websocket response: %v", errRead)
	}
	if got := gjson.GetBytes(payload, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("event type = %q, want %q: %s", got, wsEventTypeCompleted, payload)
	}
	if got := len(executor.Payloads()); got != 1 {
		t.Fatalf("executor calls = %d, want 1", got)
	}
}

// TestResponsesWebsocketKeyPolicyMultiImagePreflightDenied verifies that an
// explicit image_generation event requesting more images than the key's image
// limit allows is denied before any upstream execution, that the denied
// attempts do not consume the image budget, and that the denied events leave
// no token reservation behind.
func TestResponsesWebsocketKeyPolicyMultiImagePreflightDenied(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:       "owner",
		Name:        "wallet-key",
		Models:      []string{"gpt-5.4"},
		ImageLimits: &keypolicy.ImageLimitConfig{PerMinute: 1},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)

	executor := &websocketDirectCaptureExecutor{provider: "codex"}
	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, executor)

	send := func(request string) []byte {
		t.Helper()
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(request)); errWrite != nil {
			t.Fatalf("write websocket request: %v", errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response: %v", errRead)
		}
		return payload
	}

	// Top-level n=2 exceeds the per-minute image cap of 1.
	denied := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"n":2,"input":[],"tools":[{"type":"image_generation"}]}`)
	if got := gjson.GetBytes(denied, "type").String(); got != wsEventTypeError {
		t.Fatalf("multi-image event type = %q, want %q: %s", got, wsEventTypeError, denied)
	}
	if got := gjson.GetBytes(denied, "status").Int(); got != http.StatusTooManyRequests {
		t.Fatalf("multi-image event status = %d, want %d: %s", got, http.StatusTooManyRequests, denied)
	}
	if got := gjson.GetBytes(denied, "error.code").String(); got != keypolicy.CodeImageLimit {
		t.Fatalf("multi-image event code = %q, want %q: %s", got, keypolicy.CodeImageLimit, denied)
	}

	// request.n=2 exceeds the cap through the nested request form too.
	deniedNested := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[],"request":{"n":2,"tools":[{"type":"image_generation"}]}}`)
	if got := gjson.GetBytes(deniedNested, "type").String(); got != wsEventTypeError {
		t.Fatalf("request.n multi-image event type = %q, want %q: %s", got, wsEventTypeError, deniedNested)
	}
	if got := gjson.GetBytes(deniedNested, "error.code").String(); got != keypolicy.CodeImageLimit {
		t.Fatalf("request.n multi-image event code = %q, want %q: %s", got, keypolicy.CodeImageLimit, deniedNested)
	}

	// Neither denial reached upstream.
	if got := len(executor.Payloads()); got != 0 {
		t.Fatalf("executor calls after multi-image denials = %d, want 0 (n>1 must be enforced before upstream)", got)
	}

	// The two denied events must not hold their token reservations.
	balance, errBalance := m.Balance(kp.ID)
	if errBalance != nil {
		t.Fatalf("Balance: %v", errBalance)
	}
	available, errAvailable := m.Available(kp.ID)
	if errAvailable != nil {
		t.Fatalf("Available: %v", errAvailable)
	}
	if available != balance {
		t.Fatalf("Available = %d, Balance = %d; token reservation leaked after image-limit denial", available, balance)
	}

	// The denied attempts must not consume the image budget: one image is
	// still allowed.
	allowed := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"n":1,"input":[],"tools":[{"type":"image_generation"}]}`)
	if got := gjson.GetBytes(allowed, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("single-image event type = %q, want %q: %s", got, wsEventTypeCompleted, allowed)
	}
}

// TestResponsesWebsocketKeyPolicyNonWalletImageConsumesGlobalBudget verifies
// the user-visible contract that explicit image generation on a Responses
// websocket connection without wallet authentication (empty wallet key id)
// still consumes the global image safety budget: the first explicit image
// event in the window executes, the second is denied 429 image_limit before
// any upstream execution, and the denied event never reaches the executor.
func TestResponsesWebsocketKeyPolicyNonWalletImageConsumesGlobalBudget(t *testing.T) {
	m := newWalletPolicyManager(t)
	if _, err := m.SetImageLimits(context.Background(), keypolicy.ImageLimitConfig{PerMinute: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}

	executor := &websocketDirectCaptureExecutor{provider: "codex"}
	conn := newWalletPolicyWebsocketRig(t, m, "", executor)

	send := func(request string) []byte {
		t.Helper()
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(request)); errWrite != nil {
			t.Fatalf("write websocket request: %v", errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response: %v", errRead)
		}
		return payload
	}

	explicitImage := `{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[],"tools":[{"type":"image_generation"}]}`

	first := send(explicitImage)
	if got := gjson.GetBytes(first, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("first explicit image event type = %q, want %q: %s", got, wsEventTypeCompleted, first)
	}
	if got := len(executor.Payloads()); got != 1 {
		t.Fatalf("executor calls after first event = %d, want 1", got)
	}

	denied := send(explicitImage)
	if got := gjson.GetBytes(denied, "type").String(); got != wsEventTypeError {
		t.Fatalf("second explicit image event type = %q, want %q: %s", got, wsEventTypeError, denied)
	}
	if got := gjson.GetBytes(denied, "status").Int(); got != http.StatusTooManyRequests {
		t.Fatalf("second explicit image event status = %d, want %d: %s", got, http.StatusTooManyRequests, denied)
	}
	if got := gjson.GetBytes(denied, "error.code").String(); got != keypolicy.CodeImageLimit {
		t.Fatalf("second explicit image event code = %q, want %q: %s", got, keypolicy.CodeImageLimit, denied)
	}
	if got := len(executor.Payloads()); got != 1 {
		t.Fatalf("executor calls after denied event = %d, want 1 (denied event must not execute upstream)", got)
	}
}

func TestResponsesWebsocketKeyPolicyReleasesNonWalletImageOnFailure(t *testing.T) {
	m := newWalletPolicyManager(t)
	if _, err := m.SetImageLimits(context.Background(), keypolicy.ImageLimitConfig{PerDay: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	h := &OpenAIResponsesAPIHandler{}
	h.SetKeyPolicyManager(m)
	request := []byte(`{"type":"response.create","model":"gpt-5.4","tools":[{"type":"image_generation"}]}`)
	eventID, count, suppress, errMsg := h.enforceResponsesWebsocketKeyPolicy(nil, request, "gpt-5.4", "")
	if errMsg != nil || eventID != "" || count != 1 || suppress {
		t.Fatalf("non-wallet image policy = (%q, %d, %t, %+v), want anonymous count 1", eventID, count, suppress, errMsg)
	}

	h.releaseResponsesWebsocketKeyPolicyReservation("", eventID, count)
	if dec := m.ReserveImages(context.Background(), "", 1); !dec.Allowed {
		t.Fatalf("image budget remained consumed after failed anonymous event: %+v", dec)
	}
}

// walletFailingStreamExecutor returns an upstream error from ExecuteStream so
// the reservation-release path (no usage settlement) is exercised.
type walletFailingStreamExecutor struct{}

func (*walletFailingStreamExecutor) Identifier() string { return "codex" }

func (*walletFailingStreamExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("not implemented")
}

func (*walletFailingStreamExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	return nil, errors.New("upstream connection exploded")
}

func (*walletFailingStreamExecutor) Refresh(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	return nil, errors.New("not implemented")
}

func (*walletFailingStreamExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, errors.New("not implemented")
}

func (*walletFailingStreamExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

// TestResponsesWebsocketKeyPolicyReleasesReservationOnUpstreamFailure
// verifies that an allowed event failing upstream does not hold its estimated
// credit reservation: after the failure the key's available balance returns
// to the full balance.
func TestResponsesWebsocketKeyPolicyReleasesReservationOnUpstreamFailure(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:  "owner",
		Name:   "wallet-key",
		Models: []string{"gpt-5.4"},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)

	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, &walletFailingStreamExecutor{})

	if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[]}`)); errWrite != nil {
		t.Fatalf("write websocket request: %v", errWrite)
	}
	// The client observes a terminal error event and/or a close; drain until
	// the server finishes the event.
	for {
		if _, _, errRead := conn.ReadMessage(); errRead != nil {
			break
		}
	}

	// The release runs synchronously after the failed forward; poll the ledger
	// so a slow release is not misread as a leak.
	deadline := time.Now().Add(5 * time.Second)
	for {
		balance, errBalance := m.Balance(kp.ID)
		if errBalance != nil {
			t.Fatalf("Balance: %v", errBalance)
		}
		available, errAvailable := m.Available(kp.ID)
		if errAvailable != nil {
			t.Fatalf("Available: %v", errAvailable)
		}
		if available == balance {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Available = %d, Balance = %d; reservation leaked after upstream failure", available, balance)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestResponsesWebsocketKeyPolicyPreflightIsolationPerEvent verifies that
// each event on one wallet connection executes with its own image preflight
// state: a rapid sequence of text and explicit image events must not leak one
// event's preflight count or suppression flag into the next event's execution
// context.
func TestResponsesWebsocketKeyPolicyPreflightIsolationPerEvent(t *testing.T) {
	m := newWalletPolicyManager(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{
		Owner:  "owner",
		Name:   "wallet-key",
		Models: []string{"gpt-5.4"},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fundWalletPolicyKey(t, m, kp.ID)

	// Re-register the named usage plugin bound to this test's manager: the
	// settlement test earlier in this file registered the same name against a
	// manager whose temp dir is gone by now, and a stale registration would
	// swallow this test's usage records.
	coreusage.RegisterNamedPlugin("key-policy-ws-test", keypolicy.NewUsagePlugin(m))

	executor := &walletUsageEmittingExecutor{}
	conn := newWalletPolicyWebsocketRig(t, m, kp.ID, executor)

	send := func(request string) []byte {
		t.Helper()
		if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(request)); errWrite != nil {
			t.Fatalf("write websocket request: %v", errWrite)
		}
		_, payload, errRead := conn.ReadMessage()
		if errRead != nil {
			t.Fatalf("read websocket response: %v", errRead)
		}
		return payload
	}

	text := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[]}`)
	if got := gjson.GetBytes(text, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("text event type = %q, want %q: %s", got, wsEventTypeCompleted, text)
	}
	image := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"n":2,"input":[],"tools":[{"type":"image_generation"}]}`)
	if got := gjson.GetBytes(image, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("image event type = %q, want %q: %s", got, wsEventTypeCompleted, image)
	}
	textAgain := send(`{"type":"response.create","model":"gpt-5.4","max_output_tokens":100,"input":[]}`)
	if got := gjson.GetBytes(textAgain, "type").String(); got != wsEventTypeCompleted {
		t.Fatalf("second text event type = %q, want %q: %s", got, wsEventTypeCompleted, textAgain)
	}

	wantPreflight := []int64{0, 2, 0}
	if got := executor.PreflightCounts(); len(got) != len(wantPreflight) {
		t.Fatalf("per-event preflight counts = %v, want %v", got, wantPreflight)
	} else {
		for i := range wantPreflight {
			if got[i] != wantPreflight[i] {
				t.Fatalf("per-event preflight counts = %v, want %v", got, wantPreflight)
			}
		}
	}
	wantSuppress := []bool{true, false, true}
	if got := executor.SuppressFlags(); len(got) != len(wantSuppress) {
		t.Fatalf("per-event suppression flags = %v, want %v", got, wantSuppress)
	} else {
		for i := range wantSuppress {
			if got[i] != wantSuppress[i] {
				t.Fatalf("per-event suppression flags = %v, want %v", got, wantSuppress)
			}
		}
	}
}
