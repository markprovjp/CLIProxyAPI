package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/managementasset"
)

func newConsumerAccountTestServer(t *testing.T, manager *keypolicy.Manager) *Server {
	t.Helper()
	if manager == nil {
		return newTestServer(t)
	}
	return newTestServerWithOptions(t, WithKeyPolicyManager(manager))
}

func newConsumerAccountManager(t *testing.T) (*keypolicy.Manager, string, keypolicy.Key) {
	t.Helper()
	manager, err := keypolicy.NewManager(filepath.Join(t.TempDir(), "state.json"), keypolicy.WithSecret([]byte("unit-test-secret-0123456789abcdef")))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := manager.Load(t.Context()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := manager.SetRate(t.Context(), keypolicy.Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	secret, key, err := manager.GenerateKey(t.Context(), keypolicy.CreateKeyRequest{
		Owner:  "internal-owner",
		Name:   "Customer A",
		Models: []string{"gpt-5.5", "o4-mini"},
		Tokens: 1000,
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return manager, secret, key
}

func consumerAccountGet(t *testing.T, server *Server, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v0/account", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)
	return rr
}

func TestServeAccountPage(t *testing.T) {
	server := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/account.html", nil)
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Body.String(); got != string(managementasset.AccountHTML()) {
		t.Fatalf("page bytes differ from embedded production asset (len got=%d want=%d)", len(got), len(managementasset.AccountHTML()))
	}
	if contentType := rr.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/html") {
		t.Fatalf("content type = %q, want text/html", contentType)
	}
}

func TestServeAccountPageLocalOverride(t *testing.T) {
	server := newTestServer(t)
	override := []byte("<!doctype html><html><body>local override</body></html>")
	overridePath := filepath.Join(managementasset.StaticDir(server.configFilePath), "account.html")
	if err := os.MkdirAll(filepath.Dir(overridePath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(overridePath, override, 0o644); err != nil {
		t.Fatalf("write override: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/account.html", nil)
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	if got := rr.Body.String(); got != string(override) {
		t.Fatalf("served %q, want local override %q", got, override)
	}
}

func TestConsumerAccountServiceDisabled(t *testing.T) {
	server := newConsumerAccountTestServer(t, nil) // no key policy manager

	for _, auth := range []string{"", "Bearer some-key"} {
		rr := consumerAccountGet(t, server, auth)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("auth %q status = %d, want %d; body=%s", auth, rr.Code, http.StatusServiceUnavailable, rr.Body.String())
		}
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode error body: %v", err)
		}
		if body.Error != "service is disabled" {
			t.Fatalf("error = %q, want %q", body.Error, "service is disabled")
		}
	}
}

func TestConsumerAccountInvalidBearer(t *testing.T) {
	manager, _, _ := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	for _, auth := range []string{
		"",
		"Bearer ",
		"Bearer not-a-real-key",
		"Basic dXNlcjpwYXNz",
		"bearer not-a-real-key",
	} {
		rr := consumerAccountGet(t, server, auth)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q status = %d, want %d; body=%s", auth, rr.Code, http.StatusUnauthorized, rr.Body.String())
		}
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode error body: %v", err)
		}
		if body.Error != "invalid consumer key" {
			t.Fatalf("auth %q error = %q, want %q", auth, body.Error, "invalid consumer key")
		}
	}
}

func TestConsumerAccountDeletedKeyFailsAuth(t *testing.T) {
	manager, secret, key := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	if _, err := manager.DeleteKey(t.Context(), key.ID, "", ""); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}

	rr := consumerAccountGet(t, server, "Bearer "+secret)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("deleted key status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestConsumerAccountCacheControlHeaders(t *testing.T) {
	manager, secret, _ := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)
	serverNoManager := newConsumerAccountTestServer(t, nil)

	cases := []struct {
		name   string
		server *Server
		auth   string
		want   int
	}{
		{name: "disabled wallet", server: serverNoManager, auth: "", want: http.StatusServiceUnavailable},
		{name: "unauthorized", server: server, auth: "Bearer not-a-real-key", want: http.StatusUnauthorized},
		{name: "success", server: server, auth: "Bearer " + secret, want: http.StatusOK},
	}

	for _, tc := range cases {
		rr := consumerAccountGet(t, tc.server, tc.auth)
		if rr.Code != tc.want {
			t.Fatalf("%s status = %d, want %d", tc.name, rr.Code, tc.want)
		}
		if got := rr.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s Cache-Control = %q, want %q", tc.name, got, "no-store")
		}
		if got := rr.Header().Get("Vary"); got != "Authorization" {
			t.Fatalf("%s Vary = %q, want %q", tc.name, got, "Authorization")
		}
	}
}

func TestConsumerAccountOversizedBearer(t *testing.T) {
	manager, _, _ := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	oversized := strings.Repeat("k", maxConsumerKeyBytes+1)
	rr := consumerAccountGet(t, server, "Bearer "+oversized)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("oversized token status = %d, want %d; body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if body.Error != "invalid consumer key" {
		t.Fatalf("oversized token error = %q, want %q", body.Error, "invalid consumer key")
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("oversized token Cache-Control = %q, want %q", got, "no-store")
	}
	if got := rr.Header().Get("Vary"); got != "Authorization" {
		t.Fatalf("oversized token Vary = %q, want %q", got, "Authorization")
	}

	// At the boundary (512 bytes) the token is still not a valid wallet key,
	// so it must fail with the same uniform 401 rather than any other error.
	boundary := strings.Repeat("k", maxConsumerKeyBytes)
	rrBoundary := consumerAccountGet(t, server, "Bearer "+boundary)
	if rrBoundary.Code != http.StatusUnauthorized {
		t.Fatalf("boundary token status = %d, want %d", rrBoundary.Code, http.StatusUnauthorized)
	}
}

func TestConsumerAccountInFlightReservedTokens(t *testing.T) {
	manager, secret, key := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	// Hold a live in-flight reservation without settling it.
	_, decision := manager.Reserve(t.Context(), keypolicy.RequestMeta{KeyID: key.ID, RequestID: "inflight-1", Model: "gpt-5.5"}, 300)
	if !decision.Allowed {
		t.Fatalf("Reserve decision = %+v, want allowed", decision)
	}

	decode := func() struct {
		Snapshots struct {
			Lifetime struct {
				LimitTokens    int64 `json:"limit_tokens"`
				UsedTokens     int64 `json:"used_tokens"`
				ReservedTokens int64 `json:"reserved_tokens"`
			} `json:"lifetime"`
		} `json:"snapshots"`
		Tokens struct {
			Reserved  int64 `json:"reserved"`
			Remaining int64 `json:"remaining"`
		} `json:"tokens"`
	} {
		t.Helper()
		rr := consumerAccountGet(t, server, "Bearer "+secret)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
		}
		var resp struct {
			Snapshots struct {
				Lifetime struct {
					LimitTokens    int64 `json:"limit_tokens"`
					UsedTokens     int64 `json:"used_tokens"`
					ReservedTokens int64 `json:"reserved_tokens"`
				} `json:"lifetime"`
			} `json:"snapshots"`
			Tokens struct {
				Reserved  int64 `json:"reserved"`
				Remaining int64 `json:"remaining"`
			} `json:"tokens"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode account response: %v; body=%s", err, rr.Body.String())
		}
		return resp
	}

	resp := decode()
	if resp.Snapshots.Lifetime.LimitTokens != 1000 {
		t.Fatalf("limit tokens = %d, want 1000", resp.Snapshots.Lifetime.LimitTokens)
	}
	if resp.Snapshots.Lifetime.UsedTokens != 0 {
		t.Fatalf("used tokens = %d, want 0", resp.Snapshots.Lifetime.UsedTokens)
	}
	if resp.Snapshots.Lifetime.ReservedTokens != 300 {
		t.Fatalf("reserved tokens = %d, want 300 (live in-flight reservation)", resp.Snapshots.Lifetime.ReservedTokens)
	}
	if resp.Tokens.Reserved != 300 || resp.Tokens.Remaining != 700 {
		t.Fatalf("tokens reserved/remaining = %d/%d, want 300/700", resp.Tokens.Reserved, resp.Tokens.Remaining)
	}

	// Settling the request converts the reservation into used tokens.
	if _, err := manager.SettleUsage(t.Context(), keypolicy.UsageMeta{KeyID: key.ID, RequestID: "inflight-1", TotalTokens: 200}); err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	resp = decode()
	if resp.Snapshots.Lifetime.UsedTokens != 200 || resp.Snapshots.Lifetime.ReservedTokens != 0 {
		t.Fatalf("after settlement used/reserved = %d/%d, want 200/0", resp.Snapshots.Lifetime.UsedTokens, resp.Snapshots.Lifetime.ReservedTokens)
	}
	if resp.Tokens.Reserved != 0 || resp.Tokens.Remaining != 800 {
		t.Fatalf("after settlement tokens reserved/remaining = %d/%d, want 0/800", resp.Tokens.Reserved, resp.Tokens.Remaining)
	}
}

func TestServeAccountPageManagementStaticPathOverride(t *testing.T) {
	server := newTestServer(t)

	override := []byte("<!doctype html><html><body>mounted override</body></html>")
	overrideDir := t.TempDir()
	t.Setenv("MANAGEMENT_STATIC_PATH", overrideDir)
	if err := os.WriteFile(filepath.Join(overrideDir, "account.html"), override, 0o644); err != nil {
		t.Fatalf("write override: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/account.html", nil)
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	if got := rr.Body.String(); got != string(override) {
		t.Fatalf("served %q, want mounted override %q", got, override)
	}
}

func TestConsumerAccountValidKeyQuotaMapping(t *testing.T) {
	manager, secret, key := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	// Real settled spend: 200 tokens across one request.
	ctx := context.Background()
	_, decision := manager.Reserve(ctx, keypolicy.RequestMeta{KeyID: key.ID, RequestID: "req-1", Model: "gpt-5.5"}, 200)
	if !decision.Allowed {
		t.Fatalf("Reserve decision = %+v, want allowed", decision)
	}
	if _, err := manager.SettleUsage(ctx, keypolicy.UsageMeta{KeyID: key.ID, RequestID: "req-1", TotalTokens: 200}); err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}

	rr := consumerAccountGet(t, server, "Bearer "+secret)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp struct {
		CheckedAt time.Time `json:"checked_at"`
		Consumer  struct {
			ID            string    `json:"id"`
			Name          string    `json:"name"`
			Prefix        string    `json:"prefix"`
			Status        string    `json:"status"`
			AllowedModels []string  `json:"allowed_models"`
			CreatedAt     time.Time `json:"created_at"`
			UpdatedAt     time.Time `json:"updated_at"`
			ImagePolicy   struct {
				Enabled             bool  `json:"enabled"`
				RequestsPerMinute   int   `json:"requests_per_minute"`
				ImagesPerDay        int   `json:"images_per_day"`
				MaxImagesPerRequest int64 `json:"max_images_per_request"`
			} `json:"image_policy"`
		} `json:"consumer_key"`
		Snapshots struct {
			Lifetime struct {
				LimitTokens    int64 `json:"limit_tokens"`
				UsedTokens     int64 `json:"used_tokens"`
				ReservedTokens int64 `json:"reserved_tokens"`
			} `json:"lifetime"`
		} `json:"snapshots"`
		Requests struct {
			Today int64 `json:"today"`
			Hour  int64 `json:"hour"`
			Total int64 `json:"total"`
		} `json:"requests"`
		Tokens struct {
			Today     int64 `json:"today"`
			Hour      int64 `json:"hour"`
			Total     int64 `json:"total"`
			Reserved  int64 `json:"reserved"`
			Remaining int64 `json:"remaining"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode account response: %v; body=%s", err, rr.Body.String())
	}

	if resp.CheckedAt.IsZero() {
		t.Fatal("checked_at missing")
	}
	if resp.Consumer.ID != key.ID {
		t.Fatalf("consumer id = %q, want %q", resp.Consumer.ID, key.ID)
	}
	if resp.Consumer.Name != "Customer A" {
		t.Fatalf("consumer name = %q, want %q", resp.Consumer.Name, "Customer A")
	}
	if resp.Consumer.Prefix != key.Preview {
		t.Fatalf("consumer prefix = %q, want preview %q", resp.Consumer.Prefix, key.Preview)
	}
	if resp.Consumer.Status != "active" {
		t.Fatalf("consumer status = %q, want active", resp.Consumer.Status)
	}
	if len(resp.Consumer.AllowedModels) != 2 || resp.Consumer.AllowedModels[0] != "gpt-5.5" {
		t.Fatalf("allowed models = %v", resp.Consumer.AllowedModels)
	}
	if !resp.Consumer.CreatedAt.Equal(key.CreatedAt) || !resp.Consumer.UpdatedAt.Equal(key.UpdatedAt) {
		t.Fatalf("timestamps = %v/%v, want %v/%v", resp.Consumer.CreatedAt, resp.Consumer.UpdatedAt, key.CreatedAt, key.UpdatedAt)
	}
	if !resp.Consumer.ImagePolicy.Enabled || resp.Consumer.ImagePolicy.RequestsPerMinute != 0 || resp.Consumer.ImagePolicy.ImagesPerDay != 0 {
		t.Fatalf("image policy = %+v, want enabled with zero (unenforced) limits", resp.Consumer.ImagePolicy)
	}
	if resp.Consumer.ImagePolicy.MaxImagesPerRequest != keypolicy.MaxImageRequestCount {
		t.Fatalf("max images per request = %d, want %d", resp.Consumer.ImagePolicy.MaxImagesPerRequest, keypolicy.MaxImageRequestCount)
	}
	if resp.Snapshots.Lifetime.LimitTokens != 1000 {
		t.Fatalf("limit tokens = %d, want 1000", resp.Snapshots.Lifetime.LimitTokens)
	}
	if resp.Snapshots.Lifetime.UsedTokens != 200 {
		t.Fatalf("used tokens = %d, want 200", resp.Snapshots.Lifetime.UsedTokens)
	}
	if resp.Snapshots.Lifetime.ReservedTokens != 0 {
		t.Fatalf("reserved tokens = %d, want 0", resp.Snapshots.Lifetime.ReservedTokens)
	}
	if resp.Requests.Today != 1 || resp.Requests.Total != 1 {
		t.Fatalf("requests today/total = %d/%d, want 1/1", resp.Requests.Today, resp.Requests.Total)
	}
	if resp.Requests.Hour != 0 {
		t.Fatalf("requests hour = %d, want 0 (metric not tracked)", resp.Requests.Hour)
	}
	if resp.Tokens.Today != 200 || resp.Tokens.Total != 200 {
		t.Fatalf("tokens today/total = %d/%d, want 200/200", resp.Tokens.Today, resp.Tokens.Total)
	}
	if resp.Tokens.Hour != 0 {
		t.Fatalf("tokens hour = %d, want 0 (metric not tracked)", resp.Tokens.Hour)
	}
	if resp.Tokens.Reserved != 0 || resp.Tokens.Remaining != 800 {
		t.Fatalf("tokens reserved/remaining = %d/%d, want 0/800", resp.Tokens.Reserved, resp.Tokens.Remaining)
	}
}

func TestConsumerAccountPausedStatusAndImageLimits(t *testing.T) {
	manager, secret, key := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	// Global limits apply when the key has no per-key override.
	if _, err := manager.SetImageLimits(t.Context(), keypolicy.ImageLimitConfig{PerMinute: 2, PerDay: 20}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	if _, err := manager.PatchKey(t.Context(), key.ID, keypolicy.KeyPatch{Enabled: boolPtr(false)}); err != nil {
		t.Fatalf("PatchKey: %v", err)
	}

	rr := consumerAccountGet(t, server, "Bearer "+secret)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	var resp struct {
		Consumer struct {
			Status string `json:"status"`
			Policy struct {
				RequestsPerMinute int `json:"requests_per_minute"`
				ImagesPerDay      int `json:"images_per_day"`
			} `json:"image_policy"`
		} `json:"consumer_key"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Consumer.Status != "disabled" {
		t.Fatalf("status = %q, want disabled", resp.Consumer.Status)
	}
	if resp.Consumer.Policy.RequestsPerMinute != 2 || resp.Consumer.Policy.ImagesPerDay != 20 {
		t.Fatalf("image policy = %+v, want global limits 2/20", resp.Consumer.Policy)
	}

	// A per-key override wins over the global limits.
	override := keypolicy.ImageLimitConfig{PerMinute: 5, PerDay: 50}
	if _, err := manager.PatchKey(t.Context(), key.ID, keypolicy.KeyPatch{ImageLimits: &override}); err != nil {
		t.Fatalf("PatchKey image limits: %v", err)
	}
	rr = consumerAccountGet(t, server, "Bearer "+secret)
	var resp2 struct {
		Consumer struct {
			Policy struct {
				RequestsPerMinute int `json:"requests_per_minute"`
				ImagesPerDay      int `json:"images_per_day"`
			} `json:"image_policy"`
		} `json:"consumer_key"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp2.Consumer.Policy.RequestsPerMinute != 5 || resp2.Consumer.Policy.ImagesPerDay != 50 {
		t.Fatalf("image policy = %+v, want per-key limits 5/50", resp2.Consumer.Policy)
	}
}

func TestConsumerAccountNoSensitiveFields(t *testing.T) {
	manager, secret, key := newConsumerAccountManager(t)
	server := newConsumerAccountTestServer(t, manager)

	rr := consumerAccountGet(t, server, "Bearer "+secret)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	body := rr.Body.String()

	for _, forbidden := range []string{
		secret,           // raw wallet key
		key.Digest,       // keyed digest
		key.Owner,        // management owner
		`"digest"`,       // digest field
		`"owner"`,        // owner field
		`"notes"`,        // audit notes
		`"actor"`,        // audit actor
		`"auth_index"`,   // auth index
		`"management"`,   // management-only data
		`"recent_usage"`, // not tracked by the wallet
		`"performance"`,  // not tracked by the wallet
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response leaks sensitive field %q; body=%s", forbidden, body)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if _, ok := decoded["secret"]; ok {
		t.Fatal("response contains a secret field")
	}
}

func boolPtr(value bool) *bool {
	return &value
}
