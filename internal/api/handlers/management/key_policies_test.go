package management

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
)

func newKeyPolicyHandler(t *testing.T) (*Handler, *keypolicy.Manager) {
	t.Helper()
	m, err := keypolicy.NewManager(filepath.Join(t.TempDir(), "key-policy-state.json"), keypolicy.WithSecret([]byte("handler-test-secret-0123456789abcdef")))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	h := &Handler{}
	h.SetKeyPolicyManager(m)
	return h, m
}

func keyPolicyCall(t *testing.T, handler func(*gin.Context), method, target, paramID, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(method, target, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	if paramID != "" {
		c.Params = gin.Params{{Key: "id", Value: paramID}}
	}
	handler(c)
	return rec
}

func postKeyPolicy(t *testing.T, h *Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	return keyPolicyCall(t, h.PostKeyPolicy, http.MethodPost, "/v0/management/key-policies", "", body)
}

func createKeyPolicy(t *testing.T, h *Handler, name string) string {
	t.Helper()
	manager := h.keyPolicies()
	if manager == nil {
		t.Fatal("key policy manager missing")
	}
	_, key, err := manager.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: name})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if key.ID == "" {
		t.Fatal("created key has empty id")
	}
	return key.ID
}

func setKeyPolicyRate(t *testing.T, h *Handler, body string) {
	t.Helper()
	rec := keyPolicyCall(t, h.SetKeyPolicyRate, http.MethodPost, "/v0/management/rate", "", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("set rate status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

// writeKeyPolicyState writes a valid, checksummed keypolicy state file
// containing the given key objects, so tests can seed rows the Manager API
// cannot produce (e.g. legacy keys persisted before copy support).
func writeKeyPolicyState(t *testing.T, path string, secret []byte, keys ...string) {
	t.Helper()
	stateJSON := fmt.Sprintf(`{"version":1,"keys":[%s],"ledger":[],"rates":[],"image_limits":{},"image_usage":{},"key_image_usage":{},"updated_at":"2026-01-01T00:00:00Z"}`, strings.Join(keys, ","))
	sum := hmac.New(sha256.New, secret)
	sum.Write([]byte(stateJSON))
	payload, err := json.Marshal(struct {
		Checksum string          `json:"checksum"`
		State    json.RawMessage `json:"state"`
	}{Checksum: hex.EncodeToString(sum.Sum(nil)), State: json.RawMessage(stateJSON)})
	if err != nil {
		t.Fatalf("marshal state file: %v", err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
}

// newLegacyKeyPolicyHandler builds a handler over a seeded state file whose
// keys are exact JSON rows (legacy rows carry a digest and preview but no
// secret_ciphertext).
func newLegacyKeyPolicyHandler(t *testing.T, keys ...string) (*Handler, *keypolicy.Manager) {
	t.Helper()
	secret := []byte("handler-test-secret-0123456789abcdef")
	statePath := filepath.Join(t.TempDir(), "key-policy-state.json")
	writeKeyPolicyState(t, statePath, secret, keys...)
	m, err := keypolicy.NewManager(statePath, keypolicy.WithSecret(secret))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	h := &Handler{}
	h.SetKeyPolicyManager(m)
	return h, m
}

func TestPostKeyPolicyRejectsRawKey(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"non-empty string", `{"name":"imported","key":"qrouter_sk_OtBmG3oF0123456789abcdefghijgwTToVEe"}`},
		{"empty string", `{"name":"imported","key":""}`},
		{"null", `{"name":"imported","key":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, m := newKeyPolicyHandler(t)
			rec := postKeyPolicy(t, h, tc.body)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Error, "not supported") {
				t.Fatalf("error = %q, want mention that raw key import is not supported", body.Error)
			}
			if keys := m.ListKeys(); len(keys) != 0 {
				t.Fatalf("raw key request created %d key(s), want 0", len(keys))
			}
		})
	}
}

func TestPostKeyPolicyRequiresInitialTokens(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	cases := []struct {
		name string
		body string
	}{
		{"missing", `{"owner":"test-owner","name":"generated"}`},
		{"zero", `{"owner":"test-owner","name":"generated","tokens":0}`},
		{"negative", `{"owner":"test-owner","name":"generated","tokens":-1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postKeyPolicy(t, h, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Error, "token") {
				t.Fatalf("error = %q, want token mentioned", body.Error)
			}
			if keys := m.ListKeys(); len(keys) != 0 {
				t.Fatalf("failed create left %d key(s), want 0", len(keys))
			}
		})
	}
}

func TestPostKeyPolicyCreatesInitialTokenGrant(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	rec := postKeyPolicy(t, h, `{"owner":"test-owner","name":"generated","models":["gpt-4o"],"tokens":100000000}`)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body struct {
		Secret string `json:"secret"`
		Key    struct {
			ID          string `json:"id"`
			Owner       string `json:"owner"`
			Name        string `json:"name"`
			Preview     string `json:"preview"`
			Balance     int64  `json:"balance"`
			TokenBudget int64  `json:"token_budget"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Secret == "" || !strings.HasPrefix(body.Secret, "qrouter_sk_") {
		t.Fatalf("secret = %q, want a generated qrouter_sk_ secret", body.Secret)
	}
	if body.Key.ID == "" || body.Key.Owner != "test-owner" || body.Key.Name != "generated" || body.Key.Preview == "" {
		t.Fatalf("key = %+v, want the requested policy with a generated key", body.Key)
	}
	if body.Key.Balance != 50000000 || body.Key.TokenBudget != 100000000 {
		t.Fatalf("key funding = balance %d token_budget %d, want 50000000/100000000", body.Key.Balance, body.Key.TokenBudget)
	}
	if strings.Contains(rec.Body.String(), `"digest"`) {
		t.Fatalf("response exposes the key digest: %s", rec.Body.String())
	}
	if keys := m.ListKeys(); len(keys) != 1 {
		t.Fatalf("created %d key(s), want 1", len(keys))
	}
}

func TestPostKeyPolicyRequiresOwner(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	cases := []struct {
		name string
		body string
	}{
		{"missing", `{"name":"k","rpm":10,"tokens":100000000}`},
		{"empty", `{"owner":"","name":"k","tokens":100000000}`},
		{"blank", `{"owner":"   ","name":"k","tokens":100000000}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postKeyPolicy(t, h, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Error, "owner") {
				t.Fatalf("error = %q, want owner mentioned", body.Error)
			}
		})
	}
	if keys := m.ListKeys(); len(keys) != 0 {
		t.Fatalf("rejected create left %d key(s), want 0", len(keys))
	}
}

func TestReissueKeyPolicySecretIsNotCached(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	_, key, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: "reissue"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	rec := keyPolicyCall(t, h.ReissueKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+key.ID+"/reissue", key.ID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Secret == "" {
		t.Fatal("reissue response omitted the new secret")
	}
}

func TestCopyKeyPolicyReturnsSecretWhenCiphertextExists(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	secret, key, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: "copyable"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	rec := keyPolicyCall(t, h.CopyKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+key.ID+"/copy", key.ID, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body struct {
		Available       bool   `json:"available"`
		RequiresReissue bool   `json:"requires_reissue"`
		Secret          string `json:"secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.Available || body.RequiresReissue {
		t.Fatalf("response = %+v, want available with no reissue flag", body)
	}
	if body.Secret != secret {
		t.Fatalf("copied secret = %q, want the original generated secret", body.Secret)
	}
	if _, ok := m.Authenticate(secret); !ok {
		t.Fatal("copied secret no longer authenticates")
	}
	// The copied value must be the raw secret, never the persisted forms.
	stored, _ := m.GetKey(key.ID)
	for _, persisted := range []string{stored.SecretCiphertext, stored.Digest} {
		if persisted != "" && strings.Contains(rec.Body.String(), persisted) {
			t.Fatalf("response exposes persisted material %q: %s", persisted, rec.Body.String())
		}
	}
}

func TestCopyKeyPolicyLegacyReturnsUnavailableWithoutMutation(t *testing.T) {
	secret := []byte("handler-test-secret-0123456789abcdef")
	rawKey := "cpa_legacy-abcdefghijklmnopqrstuvwxyz123456"
	digest := keypolicy.DigestKey(secret, rawKey)
	legacyKey := fmt.Sprintf(`{"id":"legacy-1","owner":"legacy-owner","name":"legacy-key","enabled":true,"digest":%q,"preview":"cpa_legacy-abcd1234wxyz5678","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}`, digest)
	h, m := newLegacyKeyPolicyHandler(t, legacyKey)

	rec := keyPolicyCall(t, h.CopyKeyPolicy, http.MethodPost, "/v0/management/key-policies/legacy-1/copy", "legacy-1", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	available, ok := body["available"].(bool)
	if !ok || available {
		t.Fatalf("available = %v, want false: %s", body["available"], rec.Body.String())
	}
	if requires, _ := body["requires_reissue"].(bool); !requires {
		t.Fatalf("requires_reissue = %v, want true: %s", body["requires_reissue"], rec.Body.String())
	}
	if _, exposed := body["secret"]; exposed {
		t.Fatalf("legacy copy exposed a secret: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), digest) {
		t.Fatalf("response exposes the key digest: %s", rec.Body.String())
	}
	// Legacy rows must be untouched: still ciphertext-less, same digest, and
	// the raw key still authenticates.
	key, ok := m.GetKey("legacy-1")
	if !ok {
		t.Fatal("legacy key missing after copy")
	}
	if key.SecretCiphertext != "" {
		t.Fatalf("copy mutated legacy key, added ciphertext %q", key.SecretCiphertext)
	}
	if key.Digest != digest {
		t.Fatalf("copy mutated legacy digest = %q, want %q", key.Digest, digest)
	}
	if _, ok := m.Authenticate(rawKey); !ok {
		t.Fatal("legacy key stopped authenticating after copy")
	}
}

func TestCopyKeyPolicyErrors(t *testing.T) {
	t.Run("unknown id", func(t *testing.T) {
		h, _ := newKeyPolicyHandler(t)
		rec := keyPolicyCall(t, h.CopyKeyPolicy, http.MethodPost, "/v0/management/key-policies/missing/copy", "missing", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
		}
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if !strings.Contains(body.Error, "not found") {
			t.Fatalf("error = %q, want not found", body.Error)
		}
	})

	t.Run("deleted key", func(t *testing.T) {
		h, m := newKeyPolicyHandler(t)
		_, key, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: "doomed"})
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if _, err := m.DeleteKey(context.Background(), key.ID, "admin", ""); err != nil {
			t.Fatalf("DeleteKey: %v", err)
		}
		rec := keyPolicyCall(t, h.CopyKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+key.ID+"/copy", key.ID, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("deleted key copy exposed material: %s", rec.Body.String())
		}
	})

	t.Run("corrupt ciphertext fails closed", func(t *testing.T) {
		corrupt := `{"id":"corrupt-1","owner":"legacy-owner","name":"corrupt","enabled":true,"digest":"hmac256:deadbeef","preview":"qrouter_sk_1234","secret_ciphertext":"aesgcm1:!!!not-base64!!!","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}`
		h, _ := newLegacyKeyPolicyHandler(t, corrupt)
		rec := keyPolicyCall(t, h.CopyKeyPolicy, http.MethodPost, "/v0/management/key-policies/corrupt-1/copy", "corrupt-1", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if body.Error == "" {
			t.Fatal("corrupt ciphertext returned an empty error")
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("corrupt ciphertext copy exposed material: %s", rec.Body.String())
		}
	})
}

func TestPatchKeyPolicyUpdatesOwnerAndPolicy(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "before")

	rec := keyPolicyCall(t, h.PatchKeyPolicy, http.MethodPatch, "/v0/management/key-policies/"+id, id, `{"owner":"  Bob Tran  ","name":"after","enabled":false,"models":["claude-3-5-sonnet","gpt-4o"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Key struct {
			ID      string   `json:"id"`
			Owner   string   `json:"owner"`
			Name    string   `json:"name"`
			Enabled bool     `json:"enabled"`
			Preview string   `json:"preview"`
			Models  []string `json:"models"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Key.ID != id || body.Key.Owner != "Bob Tran" || body.Key.Name != "after" || body.Key.Enabled || body.Key.Preview == "" || len(body.Key.Models) != 2 || body.Key.Models[0] != "claude-3-5-sonnet" {
		t.Fatalf("patched key = %+v, want every field updated", body.Key)
	}
	if strings.Contains(rec.Body.String(), `"secret"`) {
		t.Fatalf("patch response exposes a secret: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"digest"`) {
		t.Fatalf("patch response exposes the key digest: %s", rec.Body.String())
	}
}

func TestPatchKeyPolicyRejectsEmptyOwner(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "k")

	cases := []struct {
		name string
		body string
	}{
		{"empty", `{"owner":""}`},
		{"blank", `{"owner":"   "}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := keyPolicyCall(t, h.PatchKeyPolicy, http.MethodPatch, "/v0/management/key-policies/"+id, id, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}

	// The rejected patches must not have changed the stored owner.
	rec := keyPolicyCall(t, h.GetKeyPolicy, http.MethodGet, "/v0/management/key-policies/"+id, id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Key struct {
			Owner string `json:"owner"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode get response: %v", err)
	}
	if body.Key.Owner != "test-owner" {
		t.Fatalf("owner = %q after rejected patches, want %q", body.Key.Owner, "test-owner")
	}
}

func TestListKeyPoliciesReturnsOwner(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	createKeyPolicy(t, h, "listed")

	rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Keys []struct {
			Owner string `json:"owner"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Keys) != 1 || body.Keys[0].Owner != "test-owner" {
		t.Fatalf("keys = %+v, want one key with owner %q", body.Keys, "test-owner")
	}
}

func TestKeyPolicyImageLimitsManagement(t *testing.T) {
	h, m := newKeyPolicyHandler(t)

	rec := keyPolicyCall(t, h.SetKeyPolicyImageLimits, http.MethodPut, "/v0/management/image-limits", "", `{"per_minute":2,"per_day":5}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("set status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := m.GetImageLimits(); got.PerMinute != 2 || got.PerDay != 5 {
		t.Fatalf("stored image limits = %+v, want 2/5", got)
	}

	rec = keyPolicyCall(t, h.GetKeyPolicyImageLimits, http.MethodGet, "/v0/management/image-limits", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		ImageLimits keypolicy.ImageLimitConfig `json:"image_limits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.ImageLimits.PerMinute != 2 || body.ImageLimits.PerDay != 5 {
		t.Fatalf("response image limits = %+v, want 2/5", body.ImageLimits)
	}

	rec = keyPolicyCall(t, h.SetKeyPolicyImageLimits, http.MethodPut, "/v0/management/image-limits", "", `{"per_minute":-1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestKeyPolicyListsAreCapped(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	for i := 0; i < 105; i++ {
		createKeyPolicy(t, h, fmt.Sprintf("key-%03d", i))
	}

	rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies?limit=1000", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Keys   []map[string]any `json:"keys"`
		Total  int              `json:"total"`
		Limit  int              `json:"limit"`
		Offset int              `json:"offset"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Keys) != 100 || body.Total != 105 || body.Limit != 100 || body.Offset != 0 {
		t.Fatalf("page = len %d total %d limit %d offset %d, want 100/105/100/0", len(body.Keys), body.Total, body.Limit, body.Offset)
	}
}

func TestListKeyPoliciesFiltersDeletedBeforePagination(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	deletedID := createKeyPolicy(t, h, "deleted")
	deleteRec := keyPolicyCall(t, h.DeleteKeyPolicy, http.MethodDelete, "/v0/management/key-policies/"+deletedID, deletedID, "")
	if deleteRec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, want %d: %s", deleteRec.Code, http.StatusOK, deleteRec.Body.String())
	}
	for i := range 105 {
		createKeyPolicy(t, h, fmt.Sprintf("active-%03d", i))
	}

	rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies?limit=1000", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Keys []struct {
			ID        string `json:"id"`
			DeletedAt any    `json:"deleted_at"`
		} `json:"keys"`
		Total  int `json:"total"`
		Limit  int `json:"limit"`
		Offset int `json:"offset"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Keys) != 100 || body.Total != 105 || body.Limit != 100 || body.Offset != 0 {
		t.Fatalf("page = len %d total %d limit %d offset %d, want 100/105/100/0", len(body.Keys), body.Total, body.Limit, body.Offset)
	}
	for _, key := range body.Keys {
		if key.ID == deletedID || key.DeletedAt != nil {
			t.Fatalf("list exposed deleted key %+v in body %s", key, rec.Body.String())
		}
	}

	second := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies?limit=100&offset=100", "", "")
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, want %d: %s", second.Code, http.StatusOK, second.Body.String())
	}
	if err := json.Unmarshal(second.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode second response: %v", err)
	}
	if len(body.Keys) != 5 || body.Total != 105 || body.Offset != 100 {
		t.Fatalf("second page = len %d total %d offset %d, want 5/105/100", len(body.Keys), body.Total, body.Offset)
	}
}

func TestKeyPolicyPaymentsAreCapped(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "payments-capped")
	resolvedIDs := make([]string, 0, 5)
	for i := range 105 {
		rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", fmt.Sprintf(`{"key_id":%q,"amount":100,"idempotency_key":"pay-%03d"}`, id, i))
		if rec.Code != http.StatusCreated {
			t.Fatalf("payment %d status = %d, want %d: %s", i, rec.Code, http.StatusCreated, rec.Body.String())
		}
		if i < cap(resolvedIDs) {
			var body struct {
				Payment keypolicy.LedgerEntry `json:"payment"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode payment %d: %v", i, err)
			}
			resolvedIDs = append(resolvedIDs, body.Payment.ID)
		}
	}
	for i, paymentID := range resolvedIDs {
		rec := keyPolicyCall(t, h.SetKeyPolicyPaymentStatus, http.MethodPost, "/v0/management/payments/"+paymentID+"/status", paymentID, fmt.Sprintf(`{"key_id":%q,"status":"rejected","idempotency_key":"resolve-%03d"}`, id, i))
		if rec.Code != http.StatusOK {
			t.Fatalf("resolve payment %d status = %d, want %d: %s", i, rec.Code, http.StatusOK, rec.Body.String())
		}
	}

	rec := keyPolicyCall(t, h.GetKeyPolicyPayments, http.MethodGet, "/v0/management/payments?limit=1000", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Payments []map[string]any `json:"payments"`
		Total    int              `json:"total"`
		Limit    int              `json:"limit"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Payments) != 100 || body.Total != 105 || body.Limit != 100 {
		t.Fatalf("page = len %d total %d limit %d, want 100/105/100 logical payments", len(body.Payments), body.Total, body.Limit)
	}
}

func TestAdjustKeyPolicyTokenSource(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "token-topup")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","tokens":100000000,"idempotency_key":"tok-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Entry.Type != keypolicy.EntryTopUp {
		t.Fatalf("entry type = %q, want %q", body.Entry.Type, keypolicy.EntryTopUp)
	}
	if body.Entry.Amount != 60000000 {
		t.Fatalf("amount = %d, want 60000000 (0.6 * 100000000 tokens)", body.Entry.Amount)
	}
	if body.Entry.Tokens != 100000000 {
		t.Fatalf("tokens = %d, want 100000000", body.Entry.Tokens)
	}
	if body.Entry.RateVersion != 1 {
		t.Fatalf("rate_version = %d, want 1", body.Entry.RateVersion)
	}
	if balance, err := m.Balance(id); err != nil || balance != 60000000 {
		t.Fatalf("balance = %d, %v; want 60000000", balance, err)
	}
}

func TestAdjustKeyPolicyVNDSource(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "vnd-topup")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","vnd":60000,"idempotency_key":"vnd-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Entry.Amount != 60000 {
		t.Fatalf("amount = %d, want 60000 (the VND figure)", body.Entry.Amount)
	}
	if body.Entry.Tokens != 100000 {
		t.Fatalf("tokens = %d, want 100000 (60000 / 0.6)", body.Entry.Tokens)
	}
	if body.Entry.RateVersion != 1 {
		t.Fatalf("rate_version = %d, want 1", body.Entry.RateVersion)
	}
	if balance, err := m.Balance(id); err != nil || balance != 60000 {
		t.Fatalf("balance = %d, %v; want 60000", balance, err)
	}
}

func TestAdjustKeyPolicyAmountStillWorks(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "amount-topup")

	rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","amount":500,"idempotency_key":"amt-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Entry.Amount != 500 || body.Entry.Tokens != 0 || body.Entry.RateVersion != 0 {
		t.Fatalf("entry = amount %d tokens %d rate_version %d; want 500/0/0", body.Entry.Amount, body.Entry.Tokens, body.Entry.RateVersion)
	}
	if balance, err := m.Balance(id); err != nil || balance != 500 {
		t.Fatalf("balance = %d, %v; want 500", balance, err)
	}
}

func TestAdjustKeyPolicyInvalidInputs(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "invalid-inputs")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	cases := []struct {
		name string
		body string
		want string
	}{
		{"two sources", `{"kind":"add","amount":100,"tokens":100,"idempotency_key":"x"}`, "exactly one"},
		{"no source", `{"kind":"add","idempotency_key":"x"}`, "exactly one"},
		{"negative amount", `{"kind":"add","amount":-1,"idempotency_key":"x"}`, "must not be negative"},
		{"unknown kind", `{"kind":"bonus","amount":100,"idempotency_key":"x"}`, "kind"},
		{"missing idempotency key", `{"kind":"add","amount":100}`, "idempotency key is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Error, tc.want) {
				t.Fatalf("error = %q, want substring %q", body.Error, tc.want)
			}
		})
	}

	t.Run("missing key", func(t *testing.T) {
		rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/nope/adjust", "nope", `{"kind":"add","amount":100,"idempotency_key":"x"}`)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
		}
	})
}

func TestPostKeyPolicyPaymentTokenSource(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "token-payment")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", `{"key_id":"`+id+`","tokens":100000000,"idempotency_key":"pay-tok-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		Payment keypolicy.LedgerEntry `json:"payment"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Payment.Type != keypolicy.EntryPending || body.Payment.Status != keypolicy.PaymentPending {
		t.Fatalf("payment type/status = %q/%q, want pending/waiting_bank", body.Payment.Type, body.Payment.Status)
	}
	if body.Payment.Amount != 60000000 || body.Payment.Tokens != 100000000 || body.Payment.RateVersion != 1 {
		t.Fatalf("payment = amount %d tokens %d rate_version %d; want 60000000/100000000/1", body.Payment.Amount, body.Payment.Tokens, body.Payment.RateVersion)
	}
	if balance, err := m.Balance(id); err != nil || balance != 0 {
		t.Fatalf("pending payment must not credit balance: balance = %d, %v", balance, err)
	}
}

func TestPostKeyPolicyPaymentVNDSource(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "vnd-payment")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", `{"key_id":"`+id+`","vnd":60000,"idempotency_key":"pay-vnd-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		Payment keypolicy.LedgerEntry `json:"payment"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Payment.Amount != 60000 {
		t.Fatalf("amount = %d, want 60000 (the VND figure)", body.Payment.Amount)
	}
	if body.Payment.Tokens != 100000 {
		t.Fatalf("tokens = %d, want 100000 (60000 / 0.6)", body.Payment.Tokens)
	}
	if body.Payment.RateVersion != 1 {
		t.Fatalf("rate_version = %d, want 1", body.Payment.RateVersion)
	}
}

func TestPostKeyPolicyPaymentAmountSource(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "amount-payment")

	rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", `{"key_id":"`+id+`","amount":500,"idempotency_key":"pay-amt-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		Payment keypolicy.LedgerEntry `json:"payment"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Payment.Amount != 500 || body.Payment.Tokens != 0 || body.Payment.RateVersion != 0 {
		t.Fatalf("payment = amount %d tokens %d rate_version %d; want 500/0/0", body.Payment.Amount, body.Payment.Tokens, body.Payment.RateVersion)
	}
}

func TestPostKeyPolicyPaymentInvalidInputs(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "bad-payment")

	cases := []struct {
		name string
		body string
		want string
	}{
		{"no source", `{"key_id":"` + id + `","idempotency_key":"x"}`, "exactly one"},
		{"two sources", `{"key_id":"` + id + `","amount":100,"tokens":100,"idempotency_key":"x"}`, "exactly one"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Error, tc.want) {
				t.Fatalf("error = %q, want substring %q", body.Error, tc.want)
			}
		})
	}
}

func TestSetKeyPolicyPaymentStatus(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "status-flow")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	pending := func(body string) string {
		t.Helper()
		rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("pending status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
		var resp struct {
			Payment keypolicy.LedgerEntry `json:"payment"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode pending response: %v", err)
		}
		return resp.Payment.ID
	}
	setStatus := func(entryID, status, idem string) *httptest.ResponseRecorder {
		t.Helper()
		return keyPolicyCall(t, h.SetKeyPolicyPaymentStatus, http.MethodPost, "/v0/management/payments/"+entryID+"/status", entryID, fmt.Sprintf(`{"key_id":%q,"status":%q,"idempotency_key":%q}`, id, status, idem))
	}
	checkBalance := func(want int64) {
		t.Helper()
		if balance, err := m.Balance(id); err != nil || balance != want {
			t.Fatalf("balance = %d, %v; want %d", balance, err, want)
		}
	}

	// paid credits the pending amount.
	paidID := pending(`{"key_id":"` + id + `","tokens":100000000,"idempotency_key":"p1"}`)
	rec := setStatus(paidID, "paid", "s1")
	if rec.Code != http.StatusOK {
		t.Fatalf("paid status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Payment keypolicy.LedgerEntry `json:"payment"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode paid response: %v", err)
	}
	if body.Payment.Status != keypolicy.PaymentPaid || body.Payment.Amount != 60000000 {
		t.Fatalf("paid payment = status %q amount %d, want paid/60000000", body.Payment.Status, body.Payment.Amount)
	}
	checkBalance(60000000)

	// debt parks the amount without crediting.
	debtID := pending(`{"key_id":"` + id + `","vnd":30000,"idempotency_key":"p2"}`)
	rec = setStatus(debtID, "debt", "s2")
	if rec.Code != http.StatusOK {
		t.Fatalf("debt status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode debt response: %v", err)
	}
	if body.Payment.Status != keypolicy.PaymentDebt {
		t.Fatalf("debt payment status = %q, want %q", body.Payment.Status, keypolicy.PaymentDebt)
	}
	checkBalance(60000000)

	// rejected closes the payment without crediting.
	rejID := pending(`{"key_id":"` + id + `","vnd":10000,"idempotency_key":"p3"}`)
	rec = setStatus(rejID, "rejected", "s3")
	if rec.Code != http.StatusOK {
		t.Fatalf("rejected status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode rejected response: %v", err)
	}
	if body.Payment.Status != keypolicy.PaymentRejected {
		t.Fatalf("rejected payment status = %q, want %q", body.Payment.Status, keypolicy.PaymentRejected)
	}
	checkBalance(60000000)

	// invalid status is rejected.
	rec = setStatus(paidID, "approved", "s4")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status code = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestRollbackKeyPolicyLedger(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "rollback")

	addRec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","amount":1000,"idempotency_key":"rb-add"}`)
	if addRec.Code != http.StatusOK {
		t.Fatalf("add status = %d: %s", addRec.Code, addRec.Body.String())
	}
	var added struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &added); err != nil {
		t.Fatalf("decode add response: %v", err)
	}
	if balance, err := m.Balance(id); err != nil || balance != 1000 {
		t.Fatalf("balance before rollback = %d, %v; want 1000", balance, err)
	}

	rollback := func(idem string) *httptest.ResponseRecorder {
		t.Helper()
		return keyPolicyCall(t, h.RollbackKeyPolicyLedger, http.MethodPost, "/v0/management/ledger/"+added.Entry.ID+"/rollback", added.Entry.ID, fmt.Sprintf(`{"key_id":%q,"idempotency_key":%q}`, id, idem))
	}

	rec := rollback("rb-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode rollback response: %v", err)
	}
	if body.Entry.Type != keypolicy.EntryRollback || body.Entry.RollsBack != added.Entry.ID || body.Entry.Amount != -1000 {
		t.Fatalf("rollback entry = type %q rolls_back %q amount %d; want rollback/%s/-1000", body.Entry.Type, body.Entry.RollsBack, body.Entry.Amount, added.Entry.ID)
	}
	if balance, err := m.Balance(id); err != nil || balance != 0 {
		t.Fatalf("balance after rollback = %d, %v; want 0", balance, err)
	}

	// The same entry cannot be rolled back twice.
	if rec := rollback("rb-2"); rec.Code != http.StatusBadRequest {
		t.Fatalf("second rollback status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestGetKeyPolicyLedgerAnnotatesRolledBackEntries(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "ledger-rolled-back")

	addRec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","amount":1000,"idempotency_key":"lb-add"}`)
	if addRec.Code != http.StatusOK {
		t.Fatalf("add status = %d: %s", addRec.Code, addRec.Body.String())
	}
	var added struct {
		Entry keypolicy.LedgerEntry `json:"entry"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &added); err != nil {
		t.Fatalf("decode add response: %v", err)
	}
	rbRec := keyPolicyCall(t, h.RollbackKeyPolicyLedger, http.MethodPost, "/v0/management/ledger/"+added.Entry.ID+"/rollback", added.Entry.ID, fmt.Sprintf(`{"key_id":%q,"idempotency_key":"lb-rb"}`, id))
	if rbRec.Code != http.StatusOK {
		t.Fatalf("rollback status = %d: %s", rbRec.Code, rbRec.Body.String())
	}
	ledgerRec := keyPolicyCall(t, h.GetKeyPolicyLedger, http.MethodGet, "/v0/management/ledger?key_id="+id+"&limit=10", "", "")
	if ledgerRec.Code != http.StatusOK {
		t.Fatalf("ledger status = %d: %s", ledgerRec.Code, ledgerRec.Body.String())
	}
	var body struct {
		Entries []struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			RolledBack bool   `json:"rolled_back"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(ledgerRec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode ledger response: %v", err)
	}
	found := false
	for _, entry := range body.Entries {
		if entry.Type == string(keypolicy.EntryTopUp) {
			found = entry.RolledBack
			break
		}
	}
	if !found {
		t.Fatal("top-up ledger entry not marked rolled_back=true")
	}
}

func TestGetKeyPolicyUsageSummaryWindows(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "usage")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	adjust := func(body string) {
		t.Helper()
		rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("adjust status = %d: %s", rec.Code, rec.Body.String())
		}
	}
	payment := func(body string) string {
		t.Helper()
		rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("payment status = %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Payment keypolicy.LedgerEntry `json:"payment"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode payment response: %v", err)
		}
		return resp.Payment.ID
	}
	setStatus := func(entryID, s, idem string) {
		t.Helper()
		rec := keyPolicyCall(t, h.SetKeyPolicyPaymentStatus, http.MethodPost, "/v0/management/payments/"+entryID+"/status", entryID, fmt.Sprintf(`{"key_id":%q,"status":%q,"idempotency_key":%q}`, id, s, idem))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %s = %d: %s", s, rec.Code, rec.Body.String())
		}
	}

	adjust(`{"kind":"add","amount":1000,"idempotency_key":"u-add"}`)
	setStatus(payment(`{"key_id":"`+id+`","amount":500,"idempotency_key":"u-p1"}`), "paid", "u-s1")
	payment(`{"key_id":"` + id + `","amount":700,"idempotency_key":"u-p2"}`)
	setStatus(payment(`{"key_id":"`+id+`","amount":300,"idempotency_key":"u-p3"}`), "debt", "u-s3")

	summary := func(window string) keypolicy.UsageSummary {
		t.Helper()
		rec := keyPolicyCall(t, h.GetKeyPolicyUsageSummary, http.MethodGet, "/v0/management/usage/summary?key_id="+id+"&window="+window, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("summary status = %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Summary keypolicy.UsageSummary `json:"summary"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode summary response: %v", err)
		}
		return body.Summary
	}

	want := keypolicy.UsageSummary{KeyID: id, Window: "all", TotalCredits: 1500, TotalVNDCredits: 1500, PendingBank: 700, Debt: 300}
	for _, window := range []string{"all", "today", "1d", "30d"} {
		got := summary(window)
		got.Window = "all" // windows differ only by their label
		if got != want {
			t.Fatalf("summary(%s) = %+v, want %+v", window, got, want)
		}
	}

	bogus := summary("bogus")
	if bogus != (keypolicy.UsageSummary{KeyID: id, Window: "bogus"}) {
		t.Fatalf("summary(bogus) = %+v, want an empty summary", bogus)
	}
}

func TestSetKeyPolicyRatePair(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)

	rec := keyPolicyCall(t, h.SetKeyPolicyRate, http.MethodPost, "/v0/management/rate", "", `{"per_token":0.6,"tokens":100000000,"vnd":60000}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Rate struct {
			Version  int     `json:"version"`
			PerToken float64 `json:"per_token"`
			Tokens   int64   `json:"tokens"`
			VND      int64   `json:"vnd"`
		} `json:"rate"`
		Entry struct {
			RateVersion int `json:"rate_version"`
		} `json:"entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Rate.PerToken != 0.6 || body.Rate.Tokens != 100000000 || body.Rate.VND != 60000 || body.Rate.Version != 1 {
		t.Fatalf("rate = %+v, want per_token 0.6 tokens 100000000 vnd 60000 version 1", body.Rate)
	}
	if body.Entry.RateVersion != 1 {
		t.Fatalf("entry rate_version = %d, want 1", body.Entry.RateVersion)
	}

	// A pair alone derives the per-token rate and is snapshotted with it.
	rec = keyPolicyCall(t, h.SetKeyPolicyRate, http.MethodPost, "/v0/management/rate", "", `{"tokens":200000000,"vnd":120000}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("derived status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode derived response: %v", err)
	}
	if body.Rate.PerToken != 0.0006 || body.Rate.Tokens != 200000000 || body.Rate.VND != 120000 || body.Rate.Version != 2 {
		t.Fatalf("derived rate = %+v, want per_token 0.0006 tokens 200000000 vnd 120000 version 2", body.Rate)
	}

	cases := []struct {
		name string
		body string
	}{
		{"no value", `{}`},
		{"tokens without vnd", `{"tokens":100000000}`},
		{"vnd without tokens", `{"vnd":60000}`},
		{"per token with half pair", `{"per_token":0.6,"tokens":100000000}`},
		{"negative pair", `{"per_token":0.6,"tokens":-1,"vnd":60000}`},
		{"negative per token", `{"per_token":-0.6}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := keyPolicyCall(t, h.SetKeyPolicyRate, http.MethodPost, "/v0/management/rate", "", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestListKeyPoliciesExposesWalletStatusAndTokens(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "budget")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	key := func() map[string]any {
		t.Helper()
		rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies", "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode list response: %v", err)
		}
		for _, k := range body.Keys {
			if k["id"] == id {
				return k
			}
		}
		t.Fatalf("key %s not in list: %s", id, rec.Body.String())
		return nil
	}
	num := func(k map[string]any, field string) int64 {
		t.Helper()
		v, _ := k[field].(float64)
		return int64(v)
	}
	str := func(k map[string]any, field string) string {
		t.Helper()
		v, _ := k[field].(string)
		return v
	}

	// Fresh key: active with zero token fields until a rate exists.
	k := key()
	if str(k, "status") != "active" || num(k, "token_budget") != 0 || num(k, "token_available") != 0 || num(k, "token_used") != 0 || num(k, "debt") != 0 {
		t.Fatalf("fresh key = %+v, want active with zero token fields", k)
	}
	rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","tokens":100000000,"idempotency_key":"budget-add"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("add status = %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := m.SettleUsage(context.Background(), keypolicy.UsageMeta{KeyID: id, RequestID: "budget-req", TotalTokens: 10000000, Generate: true}); err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	k = key()
	if str(k, "status") != "active" {
		t.Fatalf("status = %q, want active", str(k, "status"))
	}
	if num(k, "balance") != 54000000 || num(k, "token_budget") != 100000000 || num(k, "token_available") != 90000000 || num(k, "token_used") != 10000000 {
		t.Fatalf("budget key = %+v, want balance 54000000, budget 100000000, available 90000000, used 10000000", k)
	}

	// Paused keys report paused.
	rec = keyPolicyCall(t, h.PauseKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/pause", id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("pause status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := str(key(), "status"); got != "paused" {
		t.Fatalf("paused status = %q, want paused", got)
	}

	// An unresolved debt payment flips the status to debt.
	rec = keyPolicyCall(t, h.ResumeKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/resume", id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("resume status = %d: %s", rec.Code, rec.Body.String())
	}
	pay := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", fmt.Sprintf(`{"key_id":%q,"amount":5000,"idempotency_key":"budget-debt"}`, id))
	if pay.Code != http.StatusCreated {
		t.Fatalf("payment status = %d: %s", pay.Code, pay.Body.String())
	}
	var pending struct {
		Payment keypolicy.LedgerEntry `json:"payment"`
	}
	if err := json.Unmarshal(pay.Body.Bytes(), &pending); err != nil {
		t.Fatalf("decode payment: %v", err)
	}
	rec = keyPolicyCall(t, h.SetKeyPolicyPaymentStatus, http.MethodPost, "/v0/management/payments/"+pending.Payment.ID+"/status", pending.Payment.ID, fmt.Sprintf(`{"key_id":%q,"status":"debt","idempotency_key":"budget-debt-resolve"}`, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("debt status = %d: %s", rec.Code, rec.Body.String())
	}
	k = key()
	if str(k, "status") != "debt" || num(k, "debt") != 5000 {
		t.Fatalf("debt key = %+v, want status debt and debt 5000", k)
	}

	rec = keyPolicyCall(t, h.DeleteKeyPolicy, http.MethodDelete, "/v0/management/key-policies/"+id, id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestListKeyPoliciesKeepsTokenBudgetAcrossRateChanges(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "rate-change")
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	rec := keyPolicyCall(t, h.AdjustKeyPolicy, http.MethodPost, "/v0/management/key-policies/"+id+"/adjust", id, `{"kind":"add","tokens":100000000,"idempotency_key":"rate-change-add"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("add status = %d: %s", rec.Code, rec.Body.String())
	}
	setKeyPolicyRate(t, h, `{"per_token":0.25}`)
	if _, err := m.SettleUsage(context.Background(), keypolicy.UsageMeta{KeyID: id, RequestID: "rate-change-req", TotalTokens: 10000000, Generate: true}); err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	rec = keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	num := func(k map[string]any, field string) int64 {
		t.Helper()
		v, _ := k[field].(float64)
		return int64(v)
	}
	for _, k := range body.Keys {
		if k["id"] != id {
			continue
		}
		if num(k, "balance") != 47500000 || num(k, "token_budget") != 100000000 || num(k, "token_available") != 90000000 || num(k, "token_used") != 10000000 {
			t.Fatalf("rate-changed key = %+v, want balance 47500000, budget 100000000, available 90000000, used 10000000", k)
		}
		return
	}
	t.Fatalf("key %s not in list: %s", id, rec.Body.String())
}

func TestListKeyPoliciesSubtractsInFlightReservationsFromTokenAvailable(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	secret, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: "reserved"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	if _, err := m.Adjust(context.Background(), kp.ID, keypolicy.AdjustRequest{Kind: "add", Tokens: 100000000, IdempotencyKey: "reserve-topup"}); err != nil {
		t.Fatalf("Adjust add: %v", err)
	}
	if _, dec := m.Reserve(context.Background(), keypolicy.RequestMeta{RawKey: secret, RequestID: "reserve-1", Generate: true}, 10000000); !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	for _, k := range body.Keys {
		if k["id"] != kp.ID {
			continue
		}
		num := func(field string) int64 {
			v, _ := k[field].(float64)
			return int64(v)
		}
		if num("balance") != 50000000 || num("token_budget") != 100000000 || num("token_available") != 90000000 || num("token_used") != 0 {
			t.Fatalf("reserved key = %+v, want balance 50000000, budget 100000000, available 90000000, used 0", k)
		}
		return
	}
	t.Fatalf("key %s not in list: %s", kp.ID, rec.Body.String())
}

func TestListKeyPoliciesRestoresTokenAvailableAfterSpendRollback(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	_, kp, err := m.GenerateKey(context.Background(), keypolicy.CreateKeyRequest{Owner: "test-owner", Name: "rollback-spend"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	if _, err := m.Adjust(context.Background(), kp.ID, keypolicy.AdjustRequest{Kind: "add", Tokens: 100000000, IdempotencyKey: "rollback-spend-topup"}); err != nil {
		t.Fatalf("Adjust add: %v", err)
	}
	setKeyPolicyRate(t, h, `{"per_token":0.25}`)
	spend, err := m.SettleUsage(context.Background(), keypolicy.UsageMeta{KeyID: kp.ID, RequestID: "rollback-spend-req", TotalTokens: 10000000, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	rbRec := keyPolicyCall(t, h.RollbackKeyPolicyLedger, http.MethodPost, "/v0/management/ledger/"+spend.ID+"/rollback", spend.ID, fmt.Sprintf(`{"key_id":%q,"idempotency_key":%q}`, kp.ID, "rollback-spend-rb"))
	if rbRec.Code != http.StatusOK {
		t.Fatalf("rollback status = %d: %s", rbRec.Code, rbRec.Body.String())
	}
	rec := keyPolicyCall(t, h.GetKeyPolicies, http.MethodGet, "/v0/management/key-policies", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	for _, k := range body.Keys {
		if k["id"] != kp.ID {
			continue
		}
		num := func(field string) int64 {
			v, _ := k[field].(float64)
			return int64(v)
		}
		if num("balance") != 50000000 || num("token_budget") != 100000000 || num("token_available") != 100000000 || num("token_used") != 0 {
			t.Fatalf("rolled back key = %+v, want balance 50000000, budget 100000000, available 100000000, used 0", k)
		}
		return
	}
	t.Fatalf("key %s not in list: %s", kp.ID, rec.Body.String())
}

func TestGetKeyPolicyPaymentsResolutionState(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "payments")
	setKeyPolicyRate(t, h, `{"per_token":0.6}`)

	pending := func(body string) keypolicy.LedgerEntry {
		t.Helper()
		rec := keyPolicyCall(t, h.PostKeyPolicyPayment, http.MethodPost, "/v0/management/payments", "", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("pending status = %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Payment keypolicy.LedgerEntry `json:"payment"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode pending response: %v", err)
		}
		return resp.Payment
	}
	setStatus := func(entryID, status, idem string) keypolicy.LedgerEntry {
		t.Helper()
		rec := keyPolicyCall(t, h.SetKeyPolicyPaymentStatus, http.MethodPost, "/v0/management/payments/"+entryID+"/status", entryID, fmt.Sprintf(`{"key_id":%q,"status":%q,"idempotency_key":%q}`, id, status, idem))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %s = %d: %s", status, rec.Code, rec.Body.String())
		}
		var resp struct {
			Payment keypolicy.LedgerEntry `json:"payment"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode status response: %v", err)
		}
		return resp.Payment
	}
	type paymentList struct {
		ByID  map[string]map[string]any
		Len   int
		Total int
	}
	payments := func() paymentList {
		t.Helper()
		rec := keyPolicyCall(t, h.GetKeyPolicyPayments, http.MethodGet, "/v0/management/payments", "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("payments status = %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Payments []map[string]any `json:"payments"`
			Total    int              `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode payments response: %v", err)
		}
		byID := map[string]map[string]any{}
		for _, p := range body.Payments {
			byID[fmt.Sprint(p["id"])] = p
		}
		return paymentList{ByID: byID, Len: len(body.Payments), Total: body.Total}
	}
	str := func(p map[string]any, field string) string {
		t.Helper()
		v, _ := p[field].(string)
		return v
	}
	boolField := func(p map[string]any, field string) bool {
		t.Helper()
		v, _ := p[field].(bool)
		return v
	}

	p1 := pending(`{"key_id":"` + id + `","tokens":100000000,"idempotency_key":"r-p1"}`)
	p2 := pending(`{"key_id":"` + id + `","amount":20000,"idempotency_key":"r-p2"}`)

	// Nothing resolved yet: every pending row is actionable and the logical
	// total counts pending payments, not ledger records.
	got := payments()
	if got.Len != 2 || got.Total != 2 {
		t.Fatalf("unresolved payments = len %d total %d, want 2/2", got.Len, got.Total)
	}
	for _, pid := range []string{p1.ID, p2.ID} {
		p := got.ByID[pid]
		if boolField(p, "resolved") || !boolField(p, "actionable") || str(p, "resolution_status") != "" {
			t.Fatalf("unresolved payment %s = %+v, want resolved=false actionable=true", pid, p)
		}
	}

	// Resolve p1 as paid: the pending row is the sole logical payment row.
	resolution := setStatus(p1.ID, "paid", "r-s1")
	got = payments()
	if got.Len != 2 || got.Total != 2 {
		t.Fatalf("paid payments = len %d total %d, want 2/2", got.Len, got.Total)
	}
	p := got.ByID[p1.ID]
	if !boolField(p, "resolved") || boolField(p, "actionable") || str(p, "resolution_status") != "paid" {
		t.Fatalf("paid pending row = %+v, want resolved=true actionable=false resolution_status=paid", p)
	}
	if _, ok := got.ByID[resolution.ID]; ok {
		t.Fatalf("resolution entry %s duplicated logical payment row: %+v", resolution.ID, got.ByID)
	}
	if str(p, "resolved_at") == "" {
		t.Fatalf("paid pending row lacks resolved_at: %+v", p)
	}

	// Rolling back the resolution keeps the pending row closed and flags the
	// resolution as rolled back without creating a second payment row.
	rollback := keyPolicyCall(t, h.RollbackKeyPolicyLedger, http.MethodPost, "/v0/management/ledger/"+resolution.ID+"/rollback", resolution.ID, fmt.Sprintf(`{"key_id":%q,"idempotency_key":%q}`, id, "r-rb-1"))
	if rollback.Code != http.StatusOK {
		t.Fatalf("rollback resolution status = %d: %s", rollback.Code, rollback.Body.String())
	}
	got = payments()
	if got.Len != 2 || got.Total != 2 {
		t.Fatalf("rolled back payments = len %d total %d, want 2/2", got.Len, got.Total)
	}
	if p := got.ByID[p1.ID]; !boolField(p, "resolved") || boolField(p, "actionable") || str(p, "resolution_status") != "paid" || !boolField(p, "resolution_rolled_back") {
		t.Fatalf("rolled back paid pending row = %+v, want resolved=true actionable=false resolution_status=paid resolution_rolled_back=true", p)
	}

	// Rejected resolution likewise closes the logical row and removes its
	// action controls.
	setStatus(p2.ID, "rejected", "r-s2")
	got = payments()
	if p := got.ByID[p2.ID]; !boolField(p, "resolved") || boolField(p, "actionable") || str(p, "resolution_status") != "rejected" {
		t.Fatalf("rejected pending row = %+v, want resolved=true actionable=false resolution_status=rejected", p)
	}
}

func TestPostKeyPolicyImageLimitsRoundTrip(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	rec := postKeyPolicy(t, h, `{"owner":"test-owner","name":"img","tokens":100000000,"image_limits":{"per_minute":3,"per_day":10}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		Key struct {
			ID          string                      `json:"id"`
			ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if body.Key.ImageLimits == nil || body.Key.ImageLimits.PerMinute != 3 || body.Key.ImageLimits.PerDay != 10 {
		t.Fatalf("create response image_limits = %+v, want 3/10", body.Key.ImageLimits)
	}
	key, ok := m.GetKey(body.Key.ID)
	if !ok {
		t.Fatalf("created key %q not found", body.Key.ID)
	}
	if key.ImageLimits == nil || key.ImageLimits.PerMinute != 3 || key.ImageLimits.PerDay != 10 {
		t.Fatalf("persisted image_limits = %+v, want 3/10", key.ImageLimits)
	}
}

func TestPostKeyPolicyOmitsImageLimitsWhenAbsent(t *testing.T) {
	h, _ := newKeyPolicyHandler(t)
	setKeyPolicyRate(t, h, `{"per_token":0.5}`)
	rec := postKeyPolicy(t, h, `{"owner":"test-owner","name":"plain","tokens":100000000}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		Key struct {
			ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if body.Key.ImageLimits != nil {
		t.Fatalf("create without image_limits exposed %+v, want nil", body.Key.ImageLimits)
	}
}

func TestPatchKeyPolicyImageLimitsRoundTrip(t *testing.T) {
	h, m := newKeyPolicyHandler(t)
	id := createKeyPolicy(t, h, "img")

	rec := keyPolicyCall(t, h.PatchKeyPolicy, http.MethodPatch, "/v0/management/key-policies/"+id, id, `{"image_limits":{"per_minute":5,"per_day":20}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Key struct {
			ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode patch response: %v", err)
	}
	if body.Key.ImageLimits == nil || body.Key.ImageLimits.PerMinute != 5 || body.Key.ImageLimits.PerDay != 20 {
		t.Fatalf("patch response image_limits = %+v, want 5/20", body.Key.ImageLimits)
	}

	// A later patch without image_limits leaves the override untouched.
	rec = keyPolicyCall(t, h.PatchKeyPolicy, http.MethodPatch, "/v0/management/key-policies/"+id, id, `{"name":"img-renamed"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("second patch status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	key, ok := m.GetKey(id)
	if !ok {
		t.Fatalf("key %q not found", id)
	}
	if key.ImageLimits == nil || key.ImageLimits.PerMinute != 5 || key.ImageLimits.PerDay != 20 {
		t.Fatalf("image_limits after unrelated patch = %+v, want 5/20 unchanged", key.ImageLimits)
	}

	// The detail endpoint surfaces the override as well.
	rec = keyPolicyCall(t, h.GetKeyPolicy, http.MethodGet, "/v0/management/key-policies/"+id, id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var detail struct {
		Key struct {
			ImageLimits *keypolicy.ImageLimitConfig `json:"image_limits"`
		} `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode get response: %v", err)
	}
	if detail.Key.ImageLimits == nil || detail.Key.ImageLimits.PerMinute != 5 || detail.Key.ImageLimits.PerDay != 20 {
		t.Fatalf("get image_limits = %+v, want 5/20", detail.Key.ImageLimits)
	}

	// Negative values are rejected.
	rec = keyPolicyCall(t, h.PatchKeyPolicy, http.MethodPatch, "/v0/management/key-policies/"+id, id, `{"image_limits":{"per_minute":-1,"per_day":20}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative patch status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
