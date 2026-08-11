package keypolicy

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(filepath.Join(t.TempDir(), "key-policy-state.json"), WithSecret([]byte("unit-test-secret-0123456789abcdef")))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m
}

func failStateWrites(t *testing.T, m *Manager) func() {
	t.Helper()
	if err := os.Remove(m.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove state file: %v", err)
	}
	if err := os.Mkdir(m.path, 0o700); err != nil {
		t.Fatalf("replace state file with directory: %v", err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(m.path); err != nil {
			t.Fatalf("restore state path: %v", err)
		}
	}
}

// strongKey is a legacy cpa_-prefixed key. Digest verification is
// prefix-agnostic, so it must keep verifying: this fixture is explicit
// legacy-compatibility evidence for the qrouter_sk_ format migration.
const strongKey = "cpa_0123456789abcdef0123456789abcdef"

func TestDigestStability(t *testing.T) {
	secret := []byte("test-secret-0123456789")
	d1 := DigestKey(secret, strongKey)
	d2 := DigestKey(secret, strongKey)
	if d1 != d2 {
		t.Fatalf("digest not stable for same secret+key: %q vs %q", d1, d2)
	}
	if !VerifyKey(secret, strongKey, d1) {
		t.Fatal("VerifyKey rejected the valid key")
	}
	if DigestKey([]byte("other-secret-0123456789"), strongKey) == d1 {
		t.Fatal("digest must differ with a different secret")
	}
	if VerifyKey(secret, "cpa_0123456789abcdef0123456789abcdeX", d1) {
		t.Fatal("VerifyKey accepted a wrong key")
	}
	if VerifyKey(secret, strongKey, "sha256:deadbeef") {
		t.Fatal("VerifyKey accepted a foreign digest scheme")
	}
}

// qrouterSecretRe pins the exact generated-secret format: the qrouter_sk_
// prefix followed by exactly 36 unpadded URL-safe base64 characters.
var qrouterSecretRe = regexp.MustCompile(`^qrouter_sk_[A-Za-z0-9_-]{36}$`)

func TestGenerateKeyFormat(t *testing.T) {
	first, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if !qrouterSecretRe.MatchString(first) {
		t.Fatalf("secret %q does not match %s", first, qrouterSecretRe)
	}
	second, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if second == first {
		t.Fatal("two generated secrets are identical")
	}
}

func TestPreviewKeyShowsPrefixAndSegments(t *testing.T) {
	// User-facing example: qrouter_sk_OtBmG3oF…gwTToVEe
	const raw = "qrouter_sk_OtBmG3oF0123456789abcdefghijgwTToVEe"
	const want = "qrouter_sk_OtBmG3oF…gwTToVEe"
	got := PreviewKey(raw)
	if got != want {
		t.Fatalf("PreviewKey(%q) = %q, want %q", raw, got, want)
	}
	if got == raw || strings.Contains(got, "0123456789abcdefghij") {
		t.Fatalf("preview %q must never reveal the full secret", got)
	}
}

func TestReissueMintsFreshSecret(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Models: []string{"gpt-4o"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	secret2, kp2, err := m.Reissue(context.Background(), kp.ID)
	if err != nil {
		t.Fatalf("Reissue: %v", err)
	}
	if secret2 == secret {
		t.Fatal("reissue must mint a fresh secret, not duplicate the old one")
	}
	if kp2.Digest == kp.Digest {
		t.Fatal("reissue must not duplicate the digest")
	}
	if VerifyKey(m.secret, secret, kp2.Digest) {
		t.Fatal("old secret still matches the reissued key's digest")
	}
	if !VerifyKey(m.secret, secret2, kp2.Digest) {
		t.Fatal("fresh secret does not match the reissued key's digest")
	}
	if kp2.Name != kp.Name || !kp2.Enabled || len(kp2.Models) != 1 {
		t.Fatalf("reissue must preserve policy, got %+v", kp2)
	}
}

func TestGenerateKeyRequiresOwner(t *testing.T) {
	m := newTestManager(t)
	if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Name: "no-owner"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("GenerateKey without owner: err = %v, want ErrInvalid", err)
	}
	if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "   "}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("GenerateKey with blank owner: err = %v, want ErrInvalid", err)
	}
	if keys := m.ListKeys(); len(keys) != 0 {
		t.Fatalf("rejected create left %d key(s) behind, want 0", len(keys))
	}
}

func TestGenerateKeyTrimsAndStoresOwner(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "  Alice Nguyen  ", Name: "k", Models: []string{"gpt-4o"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if kp.Owner != "Alice Nguyen" {
		t.Fatalf("owner = %q, want trimmed %q", kp.Owner, "Alice Nguyen")
	}
	got, ok := m.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after create")
	}
	if got.Owner != "Alice Nguyen" || len(got.Models) != 1 {
		t.Fatalf("stored policy = %+v, want owner with full policy", got)
	}
}

func TestGenerateKeyCreditsInitialTokens(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.5}, "admin", "seed rate"); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Models: []string{"gpt-4o"}, Tokens: 100000000})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if secret == "" || kp.ID == "" {
		t.Fatalf("GenerateKey returned empty secret or key: secret=%q key=%+v", secret, kp)
	}
	if balance, err := m.Balance(kp.ID); err != nil || balance != 50000000 {
		t.Fatalf("balance = %d, %v; want 50000000", balance, err)
	}
	ledger := m.Ledger(kp.ID)
	if len(ledger) != 1 || ledger[0].Type != EntryTopUp || ledger[0].Tokens != 100000000 || ledger[0].RateVersion != 1 {
		t.Fatalf("ledger = %+v, want one initial top-up at rate version 1", ledger)
	}
}

func TestGenerateKeyRejectsInitialTokensWithoutRate(t *testing.T) {
	m := newTestManager(t)
	_, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Tokens: 100000000})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("GenerateKey without rate: err = %v, want ErrInvalid", err)
	}
	if keys := m.ListKeys(); len(keys) != 0 {
		t.Fatalf("failed create left %d key(s) behind, want 0", len(keys))
	}
}

func TestPatchKeyRejectsEmptyOwner(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	empty := ""
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Owner: &empty}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("patch empty owner: err = %v, want ErrInvalid", err)
	}
	blank := "   "
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Owner: &blank}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("patch blank owner: err = %v, want ErrInvalid", err)
	}
	got, ok := m.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after rejected patch")
	}
	if got.Owner != "owner" {
		t.Fatalf("owner changed despite rejection: %q", got.Owner)
	}
}

func TestPatchKeyUpdatesOwnerAndPolicy(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Models: []string{"gpt-4o"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	enabled := false
	newName := "renamed"
	newOwner := "  Bob Tran  "
	updated, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Owner: &newOwner, Name: &newName, Enabled: &enabled, Models: []string{"claude-3-5-sonnet", "gpt-4o"}})
	if err != nil {
		t.Fatalf("PatchKey: %v", err)
	}
	if updated.Owner != "Bob Tran" || updated.Name != "renamed" || updated.Enabled {
		t.Fatalf("patched policy = %+v, want owner/name/enabled updated", updated)
	}
	if len(updated.Models) != 2 || updated.Models[0] != "claude-3-5-sonnet" {
		t.Fatalf("patched policy = %+v, want models replaced", updated)
	}
	got, ok := m.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after patch")
	}
	if got.Owner != "Bob Tran" || got.Name != "renamed" || got.Enabled || len(got.Models) != 2 {
		t.Fatalf("stored policy = %+v, want patched policy", got)
	}
}

func TestReissuePreservesOwner(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "Carol", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, kp2, err := m.Reissue(context.Background(), kp.ID)
	if err != nil {
		t.Fatalf("Reissue: %v", err)
	}
	if kp2.Owner != "Carol" {
		t.Fatalf("reissue owner = %q, want %q preserved", kp2.Owner, "Carol")
	}
}

func TestRollbackCompensates(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	top, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 1000, Reason: "initial", IdempotencyKey: "topup-1"})
	if err != nil {
		t.Fatalf("Adjust add: %v", err)
	}
	sub, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "subtract", Amount: 300, Reason: "spend", IdempotencyKey: "subtract-1"})
	if err != nil {
		t.Fatalf("Adjust subtract: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 700 {
		t.Fatalf("balance after subtract = %d, want 700", bal)
	}
	rb, err := m.Rollback(context.Background(), kp.ID, sub.ID, "admin", "correction", "rollback-subtract")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Type != EntryRollback || rb.Amount != 300 || rb.RollsBack != sub.ID {
		t.Fatalf("rollback entry = %+v, want compensating +300 for %s", rb, sub.ID)
	}
	if bal, _ := m.Balance(kp.ID); bal != 1000 {
		t.Fatalf("balance after rollback = %d, want 1000", bal)
	}
	// The original entry is immutable.
	orig := m.Ledger(kp.ID)
	if len(orig) != 3 || orig[1].Amount != -300 || orig[1].Type != EntrySubtract {
		t.Fatalf("original entry mutated: %+v", orig)
	}
	// A rollback cannot itself be rolled back.
	if _, err := m.Rollback(context.Background(), kp.ID, rb.ID, "a", "again", "rollback-rollback"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rolling back a rollback = %v, want ErrInvalid", err)
	}
	// The top-up must also be rollback-able.
	if _, err := m.Rollback(context.Background(), kp.ID, top.ID, "a", "correction", "rollback-topup"); err != nil {
		t.Fatalf("rollback of top-up: %v", err)
	}
	// Compensation survives a reload from disk.
	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	if bal, _ := m2.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance after reload = %d, want 0 (1000 -300 +300 -1000)", bal)
	}
}

func TestFailedSaveRollsBackLedgerMutation(t *testing.T) {
	m := newTestManager(t)
	_, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "atomic-save"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if err := os.Remove(m.path); err != nil {
		t.Fatalf("remove state file: %v", err)
	}
	if err := os.Mkdir(m.path, 0o700); err != nil {
		t.Fatalf("replace state file with directory: %v", err)
	}

	request := AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "failed-save"}
	if _, err := m.Adjust(context.Background(), key.ID, request); err == nil {
		t.Fatal("Adjust with unwritable state path succeeded, want error")
	}
	if balance, err := m.Balance(key.ID); err != nil || balance != 0 {
		t.Fatalf("balance after failed save = %d, err=%v, want 0", balance, err)
	}
	if entries := m.Ledger(key.ID); len(entries) != 0 {
		t.Fatalf("ledger after failed save = %+v, want empty", entries)
	}

	if err := os.RemoveAll(m.path); err != nil {
		t.Fatalf("restore state path: %v", err)
	}
	entry, err := m.Adjust(context.Background(), key.ID, request)
	if err != nil {
		t.Fatalf("retry Adjust after storage recovery: %v", err)
	}
	if entry.Amount != 100 {
		t.Fatalf("retry entry amount = %d, want 100", entry.Amount)
	}
	if entries := m.Ledger(key.ID); len(entries) != 1 || entries[0].ID != entry.ID {
		t.Fatalf("ledger after retry = %+v, want one entry %s", entries, entry.ID)
	}
}

func TestFailedSaveRollsBackDirectMutations(t *testing.T) {
	t.Run("generate", func(t *testing.T) {
		m := newTestManager(t)
		restore := failStateWrites(t, m)
		if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"}); err == nil {
			t.Fatal("GenerateKey with unwritable state path succeeded, want error")
		}
		if keys := m.ListKeys(); len(keys) != 0 {
			t.Fatalf("keys after failed generate = %+v, want empty", keys)
		}
		restore()
		if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"}); err != nil {
			t.Fatalf("retry GenerateKey: %v", err)
		}
	})

	t.Run("reissue", func(t *testing.T) {
		m := newTestManager(t)
		raw, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		restore := failStateWrites(t, m)
		if _, _, err := m.Reissue(context.Background(), key.ID); err == nil {
			t.Fatal("Reissue with unwritable state path succeeded, want error")
		}
		got, _ := m.GetKey(key.ID)
		if got.Digest != key.Digest || got.Preview != key.Preview {
			t.Fatalf("key changed after failed reissue: got %+v want digest/preview unchanged", got)
		}
		if _, ok := m.Authenticate(raw); !ok {
			t.Fatal("original key stopped authenticating after failed reissue")
		}
		restore()
	})

	t.Run("patch", func(t *testing.T) {
		m := newTestManager(t)
		_, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "before"})
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		name := "after"
		restore := failStateWrites(t, m)
		if _, err := m.PatchKey(context.Background(), key.ID, KeyPatch{Name: &name}); err == nil {
			t.Fatal("PatchKey with unwritable state path succeeded, want error")
		}
		got, _ := m.GetKey(key.ID)
		if got.Name != "before" {
			t.Fatalf("name after failed patch = %q, want before", got.Name)
		}
		restore()
	})

	t.Run("delete", func(t *testing.T) {
		m := newTestManager(t)
		raw, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		restore := failStateWrites(t, m)
		if _, err := m.DeleteKey(context.Background(), key.ID, "admin", "test"); err == nil {
			t.Fatal("DeleteKey with unwritable state path succeeded, want error")
		}
		got, _ := m.GetKey(key.ID)
		if got.DeletedAt != nil {
			t.Fatalf("DeletedAt after failed delete = %v, want nil", got.DeletedAt)
		}
		if _, ok := m.Authenticate(raw); !ok {
			t.Fatal("key stopped authenticating after failed delete")
		}
		restore()
	})

	t.Run("rate", func(t *testing.T) {
		m := newTestManager(t)
		restore := failStateWrites(t, m)
		if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "admin", "test"); err == nil {
			t.Fatal("SetRate with unwritable state path succeeded, want error")
		}
		if rate := m.GetRate(); rate.Version != 0 || rate.PerToken != 0 {
			t.Fatalf("rate after failed save = %+v, want zero value", rate)
		}
		restore()
		entry, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "admin", "retry")
		if err != nil {
			t.Fatalf("retry SetRate: %v", err)
		}
		if entry.RateVersion != 1 {
			t.Fatalf("retry rate version = %d, want 1", entry.RateVersion)
		}
	})
}

func TestReserveRequiresExplicitTokenLimit(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "limit-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "missing-limit", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 0); dec.Allowed || dec.StatusCode != 400 || dec.Code != CodeTokenLimitRequired {
		t.Fatalf("Reserve without token limit = %+v, want token_limit_required 400", dec)
	}
	if avail, _ := m.Available(key.ID); avail != 100 {
		t.Fatalf("available after denied reservation = %d, want 100", avail)
	}
}

func TestReservePricesFastTierAtReservation(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 200, IdempotencyKey: "fast-reserve-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "fast-reserve", Model: "gpt-5.5", ServiceTier: "priority", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 100); dec.Allowed || dec.Code != CodeInsufficient {
		t.Fatalf("Reserve 100 fast tokens = %+v, want insufficient for 250 credits", dec)
	}
	meta.RequestID = "fast-reserve-fit"
	entry, dec := m.Reserve(context.Background(), meta, 80)
	if !dec.Allowed || entry.Amount != -200 {
		t.Fatalf("Reserve 80 fast tokens = entry %+v decision %+v, want -200 allowed", entry, dec)
	}
}

func TestSaturatePositiveClampsAtMaxInt64(t *testing.T) {
	if got := saturatePositive(float64(math.MaxInt64)); got != math.MaxInt64 {
		t.Fatalf("saturatePositive(2^63) = %d, want MaxInt64", got)
	}
	if got := saturatePositive(1e19); got != math.MaxInt64 {
		t.Fatalf("saturatePositive(1e19) = %d, want MaxInt64", got)
	}
	if got := saturatePositive(math.Inf(1)); got != math.MaxInt64 {
		t.Fatalf("saturatePositive(+Inf) = %d, want MaxInt64", got)
	}
	if got := saturatePositive(math.NaN()); got != math.MaxInt64 {
		t.Fatalf("saturatePositive(NaN) = %d, want MaxInt64", got)
	}
	if got := saturatePositive(-5); got != 0 {
		t.Fatalf("saturatePositive(-5) = %d, want 0", got)
	}
	if got := saturatePositive(0.4); got != 0 {
		t.Fatalf("saturatePositive(0.4) = %d, want 0", got)
	}
	if got := saturatePositive(0.6); got != 1 {
		t.Fatalf("saturatePositive(0.6) = %d, want 1", got)
	}
}

func TestCostLockedSaturatesAtMaxInt64(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	// math.MaxInt64 tokens at rate 1 must saturate, not wrap negative.
	if got := m.costLocked(math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("costLocked(MaxInt64 tokens @1) = %d, want MaxInt64", got)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.5}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	// Normal costs are unchanged: 1000 tokens @0.5 = 500.
	if got := m.costLocked(1000); got != 500 {
		t.Fatalf("costLocked(1000 tokens @0.5) = %d, want 500", got)
	}
}

func TestReserveDeniesSaturatedCostAndStoresNoReservation(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "sat-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "saturated", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, math.MaxInt64); dec.Allowed || dec.Code != CodeInsufficient {
		t.Fatalf("Reserve MaxInt64 tokens = %+v, want insufficient balance", dec)
	}
	if _, ok := m.reservations[reservationKey(key.ID, "saturated")]; ok {
		t.Fatal("Reserve stored a reservation despite denying saturated cost")
	}
	if avail, _ := m.Available(key.ID); avail != 100 {
		t.Fatalf("available after denied saturated reservation = %d, want 100 (no inflation)", avail)
	}
}

func TestReserveFastTierSaturatedCostDenied(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 200, IdempotencyKey: "sat-fast-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	// Base cost is 2^62 (fits), fast-tier ×2.5 must saturate, not wrap negative.
	meta := RequestMeta{RawKey: secret, RequestID: "sat-fast", Model: "gpt-5.5", ServiceTier: "priority", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, math.MaxInt64/2); dec.Allowed || dec.Code != CodeInsufficient {
		t.Fatalf("Reserve fast MaxInt64/2 tokens = %+v, want insufficient balance", dec)
	}
	if avail, _ := m.Available(key.ID); avail != 200 {
		t.Fatalf("available after denied fast saturated reservation = %d, want 200 (no inflation)", avail)
	}
}

func TestSettleUsageSaturatesCostNeverCredits(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 200, IdempotencyKey: "settle-sat-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	entry, err := m.SettleUsage(context.Background(), UsageMeta{
		RawKey: secret, RequestID: "settle-sat", Model: "gpt-5.5",
		ServiceTier: "priority", ResponseServiceTier: "priority",
		TotalTokens: math.MaxInt64 / 2, Generate: true,
	})
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if entry.Amount >= 0 {
		t.Fatalf("settlement amount = %d, want a negative spend (saturated cost)", entry.Amount)
	}
	if entry.Amount != -math.MaxInt64 {
		t.Fatalf("settlement amount = %d, want -MaxInt64 (saturated)", entry.Amount)
	}
	balance, err := m.Balance(key.ID)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if balance >= 200 {
		t.Fatalf("balance after saturated settlement = %d, want < 200 (no credit)", balance)
	}
}

func TestRequestIDCollisionDoesNotCrossWalletKeys(t *testing.T) {
	m := newTestManager(t)
	secretA, keyA, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "a"})
	if err != nil {
		t.Fatalf("GenerateKey A: %v", err)
	}
	secretB, keyB, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "b"})
	if err != nil {
		t.Fatalf("GenerateKey B: %v", err)
	}
	for i, keyID := range []string{keyA.ID, keyB.ID} {
		if _, err := m.Adjust(context.Background(), keyID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "collision-balance-" + string(rune('a'+i))}); err != nil {
			t.Fatalf("Adjust key %s: %v", keyID, err)
		}
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	metaA := RequestMeta{RawKey: secretA, RequestID: "collision", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), metaA, 10); !dec.Allowed {
		t.Fatalf("Reserve A: %+v", dec)
	}
	metaB := RequestMeta{RawKey: secretB, RequestID: "collision", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), metaB, 10); !dec.Allowed {
		t.Fatalf("Reserve B collision: %+v", dec)
	}
	if len(m.reservations) != 2 {
		t.Fatalf("reservations after same request id = %+v, want two key-scoped reservations", m.reservations)
	}
	spendA, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secretA, RequestID: "collision", Model: "gpt-4o", TotalTokens: 10, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage A: %v", err)
	}
	spendB, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secretB, RequestID: "collision", Model: "gpt-4o", TotalTokens: 10, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage B: %v", err)
	}
	if spendA.ID == spendB.ID || spendB.KeyID != keyB.ID {
		t.Fatalf("cross-key settlement deduped: A=%+v B=%+v", spendA, spendB)
	}
}

func TestExpiredReservationIsPruned(t *testing.T) {
	m := newTestManager(t)
	_, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "ttl-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	m.reservations[reservationKey(key.ID, "stale")] = reservation{RequestID: "stale", KeyID: key.ID, EstCost: 80, CreatedAt: time.Now().Add(-reservationTTL - time.Second)}
	if avail, err := m.Available(key.ID); err != nil || avail != 100 {
		t.Fatalf("Available after stale reservation = %d, err=%v, want 100", avail, err)
	}
	if len(m.reservations) != 0 {
		t.Fatalf("reservations after prune = %+v, want empty", m.reservations)
	}
}

func TestPresentedKeyRejectsQueryCredentials(t *testing.T) {
	req := httptest.NewRequest("GET", "/v1/models?key=wallet-secret&auth_token=wallet-secret-2", nil)
	if raw, source := presentedKey(req); raw != "" || source != "" {
		t.Fatalf("presentedKey query credential = %q/%q, want empty", raw, source)
	}
	req.Header.Set("X-Api-Key", "wallet-secret")
	if raw, source := presentedKey(req); raw != "wallet-secret" || source != "x-api-key" {
		t.Fatalf("presentedKey header credential = %q/%q", raw, source)
	}
}

func TestFailedSettlementKeepsReservation(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "settle-fail-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "settle-fail", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 80); !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	restore := failStateWrites(t, m)
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "settle-fail", Model: "gpt-4o", TotalTokens: 80, Generate: true}); err == nil {
		t.Fatal("SettleUsage with unwritable state path succeeded, want error")
	}
	if avail, _ := m.Available(key.ID); avail != 20 {
		t.Fatalf("available after failed settlement = %d, want reserved 20", avail)
	}
	if _, ok := m.reservations[reservationKey(key.ID, "settle-fail")]; !ok {
		t.Fatal("reservation was lost after failed settlement")
	}
	restore()
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "settle-fail", Model: "gpt-4o", TotalTokens: 80, Generate: true}); err != nil {
		t.Fatalf("retry SettleUsage: %v", err)
	}
	if avail, _ := m.Available(key.ID); avail != 20 {
		t.Fatalf("available after retry settlement = %d, want 20", avail)
	}
	if _, ok := m.reservations[reservationKey(key.ID, "settle-fail")]; ok {
		t.Fatal("reservation survived successful settlement")
	}
}

func TestSettlementIdempotent(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100_000, IdempotencyKey: "settlement-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil { // 1 credit per token
		t.Fatalf("SetRate: %v", err)
	}

	meta := RequestMeta{RawKey: secret, RequestID: "req-1", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 1000); !dec.Allowed {
		t.Fatalf("Reserve denied: %+v", dec)
	}
	if avail, _ := m.Available(kp.ID); avail != 99_000 {
		t.Fatalf("available after reserve = %d, want 99000", avail)
	}
	usage := UsageMeta{RawKey: secret, RequestID: "req-1", Model: "gpt-4o", TotalTokens: 800, Generate: true}
	e1, err := m.SettleUsage(context.Background(), usage)
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if e1.Type != EntrySpend || e1.Amount != -800 || e1.RateVersion != 1 {
		t.Fatalf("spend entry = %+v", e1)
	}
	// Second settle returns the same entry and does not charge twice.
	e2, err := m.SettleUsage(context.Background(), usage)
	if err != nil {
		t.Fatalf("second SettleUsage: %v", err)
	}
	if e2.ID != e1.ID {
		t.Fatalf("settle not idempotent: %s != %s", e2.ID, e1.ID)
	}
	if bal, _ := m.Balance(kp.ID); bal != 99_200 {
		t.Fatalf("balance = %d, want 99200 (charged once)", bal)
	}
	if avail, _ := m.Available(kp.ID); avail != 99_200 {
		t.Fatalf("available after settle = %d, want 99200", avail)
	}

	// Failed requests skip settlement and release the matching reservation.
	failedMeta := meta
	failedMeta.RequestID = "req-2"
	if _, dec := m.Reserve(context.Background(), failedMeta, 500); !dec.Allowed {
		t.Fatalf("Reserve req-2 denied: %+v", dec)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "req-2", TotalTokens: 400, Failed: true, Generate: true}); err != nil {
		t.Fatalf("SettleUsage failed request: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 99_200 {
		t.Fatalf("balance after failed request = %d, want 99200 (no charge)", bal)
	}
	if avail, _ := m.Available(kp.ID); avail != 99_200 {
		t.Fatalf("available after failed request = %d, want 99200 (reservation released)", avail)
	}

	// A reserved wallet generation is still billed even if the client body made
	// the usage record say Generate=false.
	nonGenerateMeta := meta
	nonGenerateMeta.RequestID = "req-3"
	if _, dec := m.Reserve(context.Background(), nonGenerateMeta, 500); !dec.Allowed {
		t.Fatalf("Reserve req-3 denied: %+v", dec)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "req-3", TotalTokens: 400, Generate: false}); err != nil {
		t.Fatalf("SettleUsage client-marked non-generate: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 98_800 {
		t.Fatalf("balance after client-marked non-generate request = %d, want 98800", bal)
	}

	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "never-reserved-non-generate", TotalTokens: 10, Generate: false}); err != nil {
		t.Fatalf("settle unreserved non-generate: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 98_800 {
		t.Fatalf("balance after unreserved non-generate settle = %d, want 98800", bal)
	}

	// Settling an unreserved request still charges actuals (reservations are
	// best-effort holds; settlement is the authoritative debit).
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "never-reserved", TotalTokens: 10, Generate: true}); err != nil {
		t.Fatalf("settle without reservation: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 98_790 {
		t.Fatalf("balance after unreserved settle = %d, want 98790", bal)
	}
}

func TestUnderfundedSettlementRecordsOneNegativeSpend(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "underfunded-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "underfunded", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 50); !dec.Allowed {
		t.Fatalf("Reserve denied: %+v", dec)
	}
	usage := UsageMeta{RawKey: secret, RequestID: "underfunded", Model: "gpt-4o", TotalTokens: 150, Generate: true}
	first, err := m.SettleUsage(context.Background(), usage)
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	second, err := m.SettleUsage(context.Background(), usage)
	if err != nil {
		t.Fatalf("second SettleUsage: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("settlement was not idempotent: %s != %s", second.ID, first.ID)
	}
	spends := 0
	for _, entry := range m.state.Ledger {
		if entry.Type == EntrySpend && entry.RequestID == "underfunded" {
			spends++
		}
	}
	if spends != 1 {
		t.Fatalf("spend entries for underfunded request = %d, want 1", spends)
	}
	if bal, _ := m.Balance(kp.ID); bal != -50 {
		t.Fatalf("balance after underfunded settlement = %d, want -50", bal)
	}
}

func TestSettleUsageReleasesReservationOnInvalidRequest(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "invalid-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "invalid-req", Model: "gpt-4o", Generate: true}
	if _, dec := m.Reserve(context.Background(), meta, 80); !dec.Allowed {
		t.Fatalf("Reserve denied: %+v", dec)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "invalid-req", Model: "gpt-4o", TotalTokens: -1, Generate: true}); err == nil {
		t.Fatal("SettleUsage negative tokens = nil error, want ErrInvalid")
	}
	if avail, _ := m.Available(kp.ID); avail != 100 {
		t.Fatalf("available after invalid settlement = %d, want 100", avail)
	}
}

func TestFastTierSettlementMultiplier(t *testing.T) {
	m := newTestManager(t)
	secret, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	settle := func(meta UsageMeta) LedgerEntry {
		t.Helper()
		meta.RawKey = secret
		meta.Generate = true
		entry, err := m.SettleUsage(context.Background(), meta)
		if err != nil {
			t.Fatalf("SettleUsage %+v: %v", meta, err)
		}
		return entry
	}

	// GPT-5.6-family fast requests bill at 2x the credit rate; the token count
	// recorded is the real one, not the multiplied one.
	apiFast := settle(UsageMeta{RequestID: "fast-1", Model: "gpt-5.6-sol", TotalTokens: 100, ServiceTier: "priority"})
	if apiFast.Amount != -200 {
		t.Fatalf("gpt-5.6 fast spend amount = %d, want -200 (100 tokens * 1.0 * 2x)", apiFast.Amount)
	}
	if apiFast.Tokens != 100 {
		t.Fatalf("gpt-5.6 fast spend tokens = %d, want 100 (rate multiplier, not token multiplier)", apiFast.Tokens)
	}
	if apiFast.ServiceTier != "priority" {
		t.Fatalf("gpt-5.6 fast spend service_tier = %q, want priority", apiFast.ServiceTier)
	}

	// Response tier takes precedence over the requested tier: a downgrade
	// billed as default stays at the plain rate.
	downgraded := settle(UsageMeta{RequestID: "fast-2b", Model: "gpt-5.6", TotalTokens: 100, ServiceTier: "priority", ResponseServiceTier: "default"})
	if downgraded.Amount != -100 || downgraded.ServiceTier != "default" {
		t.Fatalf("downgraded spend = amount %d tier %q, want -100/default", downgraded.Amount, downgraded.ServiceTier)
	}

	// GPT-5.5 fast requests bill at 2.5x when the response tier is fast.
	chatFast := settle(UsageMeta{RequestID: "fast-2", Model: "gpt-5.5", TotalTokens: 100, ResponseServiceTier: "fast"})
	if chatFast.Amount != -250 || chatFast.ServiceTier != "fast" {
		t.Fatalf("gpt-5.5 fast spend = amount %d tier %q, want -250/fast", chatFast.Amount, chatFast.ServiceTier)
	}
	// Tier matching is case-insensitive and trimmed.
	upper := settle(UsageMeta{RequestID: "fast-3", Model: "gpt-5.6", TotalTokens: 100, ServiceTier: " Priority "})
	if upper.Amount != -200 {
		t.Fatalf("case-insensitive priority spend amount = %d, want -200", upper.Amount)
	}

	// Default and unknown tiers bill at the plain rate.
	for _, tc := range []struct {
		name   string
		model  string
		tier   string
		idem   string
		amount int64
	}{
		{"default", "gpt-5.6", "default", "plain-1", -100},
		{"empty", "gpt-5.6", "", "plain-2", -100},
		{"unknown", "gpt-5.6", "flex", "plain-3", -100},
		{"unsupported-model", "gpt-4o", "priority", "plain-4", -100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := settle(UsageMeta{RequestID: tc.idem, Model: tc.model, TotalTokens: 100, ServiceTier: tc.tier})
			if entry.Amount != tc.amount {
				t.Fatalf("spend amount = %d, want %d", entry.Amount, tc.amount)
			}
		})
	}
}

func TestReserveUsesDistinctRequestIDs(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "reservation-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	if _, dec := m.Reserve(context.Background(), RequestMeta{RawKey: secret, RequestID: "r1", Generate: true}, 60); !dec.Allowed {
		t.Fatalf("Reserve r1 denied: %+v", dec)
	}
	if _, dec := m.Reserve(context.Background(), RequestMeta{RawKey: secret, RequestID: "r2", Generate: true}, 40); !dec.Allowed {
		t.Fatalf("Reserve r2 denied: %+v", dec)
	}
	if avail, _ := m.Available(kp.ID); avail != 0 {
		t.Fatalf("available after two reservations = %d, want 0", avail)
	}
	if _, dec := m.Reserve(context.Background(), RequestMeta{RawKey: secret, RequestID: "r3", Generate: true}, 1); dec.Allowed || dec.Code != CodeInsufficient {
		t.Fatalf("Reserve r3 = %+v, want insufficient balance", dec)
	}
}

func TestEvaluateDecisions(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 1000, IdempotencyKey: "evaluate-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.01}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	meta := RequestMeta{RawKey: secret, Generate: true}
	if dec := m.Evaluate(meta); !dec.Allowed || dec.KeyID != kp.ID {
		t.Fatalf("Evaluate healthy key = %+v, want allowed", dec)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: "cpa_ffffffffffffffffffffffffffffffff"}); dec.Allowed || dec.Code != CodeInvalidKey || dec.StatusCode != 401 {
		t.Fatalf("Evaluate unknown key = %+v", dec)
	}

	// Paused key.
	paused := false
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Enabled: &paused}); err != nil {
		t.Fatalf("PatchKey: %v", err)
	}
	if dec := m.Evaluate(meta); dec.Allowed || dec.Code != CodeKeyPaused || dec.StatusCode != 403 {
		t.Fatalf("Evaluate paused key = %+v", dec)
	}
	enabled := true
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("PatchKey: %v", err)
	}

	// Zero balance blocks when the rate is positive.
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "subtract", Amount: 1000, IdempotencyKey: "evaluate-zero"}); err != nil {
		t.Fatalf("Adjust subtract: %v", err)
	}
	if dec := m.Evaluate(meta); dec.Allowed || dec.Code != CodeInsufficient || dec.StatusCode != 402 {
		t.Fatalf("Evaluate zero balance = %+v", dec)
	}
}

func TestEvaluateEnforcesModelAllowlist(t *testing.T) {
	m := newTestManager(t)
	secret, key, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Models: []string{"gpt-4o"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), key.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "allowlist-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	if dec := m.Evaluate(RequestMeta{RawKey: secret}); !dec.Allowed {
		t.Fatalf("Evaluate non-generation without model = %+v, want allowed", dec)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Model: "gpt-4o", Generate: true}); !dec.Allowed {
		t.Fatalf("Evaluate allowed model = %+v, want allowed", dec)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); dec.Allowed || dec.Code != CodeModelNotAllowed || dec.StatusCode != 403 {
		t.Fatalf("Evaluate missing model = %+v, want model_not_allowed 403", dec)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Model: "claude-3-5-sonnet", Generate: true}); dec.Allowed || dec.Code != CodeModelNotAllowed || dec.StatusCode != 403 {
		t.Fatalf("Evaluate blocked model = %+v, want model_not_allowed 403", dec)
	}
}

func TestEvaluateRequiresRateForGeneration(t *testing.T) {
	m := newTestManager(t)
	secret, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Model: "gpt-4o", Generate: true}); dec.Allowed || dec.Code != CodeRateRequired || dec.StatusCode != 503 {
		t.Fatalf("Evaluate without rate = %+v, want rate_required 503", dec)
	}
}

func TestGlobalImageLimitsPersistDailyCount(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.SetImageLimits(context.Background(), ImageLimitConfig{PerDay: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	if dec := m.ReserveImage(context.Background(), ""); !dec.Allowed {
		t.Fatalf("ReserveImage first = %+v, want allowed", dec)
	}

	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	if dec := m2.ReserveImage(context.Background(), ""); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 {
		t.Fatalf("ReserveImage over daily limit = %+v, want image_limit 429", dec)
	}
}

func TestPerKeyImageLimitsOmittedMeansNoOverride(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if kp.ImageLimits != nil {
		t.Fatalf("key created without image_limits has %+v, want nil", kp.ImageLimits)
	}
	for i := 0; i < 3; i++ {
		if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
			t.Fatalf("ReserveImage %d for key without limits = %+v, want allowed", i+1, dec)
		}
	}
}

func TestPerKeyImageLimitsPerMinuteEnforced(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerMinute: 1}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
		t.Fatalf("first ReserveImage = %+v, want allowed", dec)
	}
	// Two calls back to back land inside the same one-minute window.
	if dec := m.ReserveImage(context.Background(), kp.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 {
		t.Fatalf("second ReserveImage within a minute = %+v, want image_limit 429", dec)
	}
}

func TestPerKeyImageLimitsIsolatedBetweenKeys(t *testing.T) {
	m := newTestManager(t)
	_, limited, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "limited", ImageLimits: &ImageLimitConfig{PerDay: 1}})
	if err != nil {
		t.Fatalf("GenerateKey limited: %v", err)
	}
	_, other, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "other", ImageLimits: &ImageLimitConfig{PerDay: 10}})
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}
	_, plain, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "plain"})
	if err != nil {
		t.Fatalf("GenerateKey plain: %v", err)
	}

	if dec := m.ReserveImage(context.Background(), limited.ID); !dec.Allowed {
		t.Fatalf("limited key first = %+v, want allowed", dec)
	}
	if dec := m.ReserveImage(context.Background(), limited.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 {
		t.Fatalf("limited key second = %+v, want image_limit 429", dec)
	}
	for _, id := range []string{other.ID, plain.ID} {
		if dec := m.ReserveImage(context.Background(), id); !dec.Allowed {
			t.Fatalf("ReserveImage %s = %+v, want allowed", id, dec)
		}
	}
}

func TestPerKeyImageLimitsStackWithGlobal(t *testing.T) {
	// Per-key cap binds first while the shared global budget still has room.
	m := newTestManager(t)
	if _, err := m.SetImageLimits(context.Background(), ImageLimitConfig{PerDay: 5}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	_, limited, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerDay: 1}})
	if err != nil {
		t.Fatalf("GenerateKey limited: %v", err)
	}
	_, plain, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey plain: %v", err)
	}

	if dec := m.ReserveImage(context.Background(), limited.ID); !dec.Allowed {
		t.Fatalf("limited key first = %+v, want allowed", dec)
	}
	if dec := m.ReserveImage(context.Background(), limited.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 || !strings.Contains(dec.Message, "per-key") {
		t.Fatalf("limited key second = %+v, want per-key image_limit 429", dec)
	}
	if dec := m.ReserveImage(context.Background(), plain.ID); !dec.Allowed {
		t.Fatalf("plain key after limited key blocked = %+v, want allowed", dec)
	}

	// Global cap binds first when it is tighter than the per-key cap.
	m2 := newTestManager(t)
	if _, err := m2.SetImageLimits(context.Background(), ImageLimitConfig{PerDay: 1}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	_, generous, err := m2.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerDay: 10}})
	if err != nil {
		t.Fatalf("GenerateKey generous: %v", err)
	}
	if dec := m2.ReserveImage(context.Background(), generous.ID); !dec.Allowed {
		t.Fatalf("generous key first = %+v, want allowed", dec)
	}
	if dec := m2.ReserveImage(context.Background(), generous.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 || !strings.Contains(dec.Message, "global") {
		t.Fatalf("generous key second = %+v, want global image_limit 429", dec)
	}
}

func TestPerKeyImageDailyUsagePersistsAcrossLoad(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerDay: 1}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
		t.Fatalf("ReserveImage first = %+v, want allowed", dec)
	}

	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	if dec := m2.ReserveImage(context.Background(), kp.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 {
		t.Fatalf("ReserveImage over per-key daily limit after reload = %+v, want image_limit 429", dec)
	}
}

func TestPerKeyImageLimitsPatchUpdateAndClear(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Patch sets a per-key cap; the key is then limited.
	updated, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{ImageLimits: &ImageLimitConfig{PerDay: 1}})
	if err != nil {
		t.Fatalf("PatchKey set: %v", err)
	}
	if updated.ImageLimits == nil || updated.ImageLimits.PerDay != 1 {
		t.Fatalf("patched image limits = %+v, want per_day 1", updated.ImageLimits)
	}
	if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
		t.Fatalf("ReserveImage after setting cap = %+v, want allowed", dec)
	}
	if dec := m.ReserveImage(context.Background(), kp.ID); dec.Allowed || dec.Code != CodeImageLimit || dec.StatusCode != 429 {
		t.Fatalf("ReserveImage over patched cap = %+v, want image_limit 429", dec)
	}

	// Patching zero values clears the override.
	updated, err = m.PatchKey(context.Background(), kp.ID, KeyPatch{ImageLimits: &ImageLimitConfig{}})
	if err != nil {
		t.Fatalf("PatchKey clear: %v", err)
	}
	if updated.ImageLimits != nil {
		t.Fatalf("cleared image limits = %+v, want nil", updated.ImageLimits)
	}
	if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
		t.Fatalf("ReserveImage after clearing cap = %+v, want allowed", dec)
	}

	// Negative values are rejected on both create and patch.
	if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerMinute: -1}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("create with negative image limits: err = %v, want ErrInvalid", err)
	}
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{ImageLimits: &ImageLimitConfig{PerDay: -2}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("patch with negative image limits: err = %v, want ErrInvalid", err)
	}
}

func TestImageSettlementSubtractsPreflightCount(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerDay: 10}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetImageLimits(context.Background(), ImageLimitConfig{PerDay: 10}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}

	if dec := m.ReserveImages(context.Background(), kp.ID, 2); !dec.Allowed {
		t.Fatalf("ReserveImages first: %+v", dec)
	}
	if entry, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: "img-1", ImageCount: 2, ImagePreflightCount: 2, Generate: true}); err != nil {
		t.Fatalf("SettleUsage first: %v", err)
	} else if entry.Images != 2 {
		t.Fatalf("first entry images = %d, want 2", entry.Images)
	}
	if got := m.state.ImageUsage.Count; got != 2 {
		t.Fatalf("global image count after full preflight = %d, want 2", got)
	}
	if got := m.state.KeyImageUsage[kp.ID].Count; got != 2 {
		t.Fatalf("key image count after full preflight = %d, want 2", got)
	}

	if dec := m.ReserveImages(context.Background(), kp.ID, 1); !dec.Allowed {
		t.Fatalf("ReserveImages second: %+v", dec)
	}
	if entry, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: "img-2", ImageCount: 3, ImagePreflightCount: 1, Generate: true}); err != nil {
		t.Fatalf("SettleUsage second: %v", err)
	} else if entry.Images != 3 {
		t.Fatalf("second entry images = %d, want 3", entry.Images)
	}
	if got := m.state.ImageUsage.Count; got != 5 {
		t.Fatalf("global image count after partial preflight = %d, want 5", got)
	}
	if got := m.state.KeyImageUsage[kp.ID].Count; got != 5 {
		t.Fatalf("key image count after partial preflight = %d, want 5", got)
	}
}

func TestFailedSettlementReleasesRequestImageReservationOnce(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerMinute: 1, PerDay: 10}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "img-fail-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	if _, err := m.SetImageLimits(context.Background(), ImageLimitConfig{PerMinute: 1, PerDay: 10}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}
	res, dec := m.Reserve(context.Background(), RequestMeta{RawKey: secret, RequestID: "img-fail", Model: "gpt-4o", Generate: true}, 1)
	if !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	if dec := m.ReserveImagesForRequest(context.Background(), kp.ID, res.RequestID, 1); !dec.Allowed {
		t.Fatalf("ReserveImagesForRequest: %+v", dec)
	}
	if got := m.state.ImageUsage.Count; got != 1 {
		t.Fatalf("global daily image count after reserve = %d, want 1", got)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: res.RequestID, Failed: true, Generate: true}); err != nil {
		t.Fatalf("failed SettleUsage: %v", err)
	}
	if got := m.state.ImageUsage.Count; got != 0 {
		t.Fatalf("global daily image count after failed settlement = %d, want 0", got)
	}
	if got := m.state.KeyImageUsage[kp.ID].Count; got != 0 {
		t.Fatalf("key daily image count after failed settlement = %d, want 0", got)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: res.RequestID, Failed: true, Generate: true}); err != nil {
		t.Fatalf("second failed SettleUsage: %v", err)
	}
	if got := m.state.ImageUsage.Count; got != 0 {
		t.Fatalf("global daily image count after duplicate failure = %d, want 0", got)
	}
	m.mu.Lock()
	minuteHits := m.windowCountLocked("image:global")
	m.mu.Unlock()
	if minuteHits != 1 {
		t.Fatalf("global minute image hits after failed settlement = %d, want 1 (anonymous minute hits are not refunded)", minuteHits)
	}
}

func TestUsageSummaryIgnoresRolledBackEntries(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	top, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 1000, IdempotencyKey: "summary-top"})
	if err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	spend, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "summary-spend", TotalTokens: 100, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if _, err := m.Rollback(context.Background(), kp.ID, spend.ID, "admin", "undo spend", "summary-rb-spend"); err != nil {
		t.Fatalf("Rollback spend: %v", err)
	}
	if _, err := m.Rollback(context.Background(), kp.ID, top.ID, "admin", "undo top", "summary-rb-top"); err != nil {
		t.Fatalf("Rollback top-up: %v", err)
	}
	sum := m.UsageSummary(kp.ID, "all")
	if sum.Requests != 0 || sum.TotalTokens != 0 || sum.TotalSpend != 0 || sum.TotalCredits != 0 {
		t.Fatalf("summary after rollbacks = %+v, want rolled-back spend and credit ignored", sum)
	}
}

func TestImageSettlementPreservesActualCountAndBoundsUsageCounters(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerDay: 1000}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetImageLimits(context.Background(), ImageLimitConfig{PerDay: 1000}); err != nil {
		t.Fatalf("SetImageLimits: %v", err)
	}

	entry, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: "img-huge", ImageCount: math.MaxInt64, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage huge image count: %v", err)
	}
	if entry.Images != math.MaxInt64 {
		t.Fatalf("ledger images = %d, want actual MaxInt64", entry.Images)
	}
	if got := m.state.ImageUsage.Count; got != int(MaxImageRequestCount) {
		t.Fatalf("global image usage count = %d, want bounded %d", got, MaxImageRequestCount)
	}
	if got := m.state.KeyImageUsage[kp.ID].Count; got != int(MaxImageRequestCount) {
		t.Fatalf("key image usage count = %d, want bounded %d", got, MaxImageRequestCount)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{KeyID: kp.ID, RequestID: "img-negative", ImageCount: -1, Generate: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SettleUsage negative image count: err = %v, want ErrInvalid", err)
	}
}

func TestPerKeyImageLimitsJSONShape(t *testing.T) {
	// Pins the wire shape the management API and wallet UI compile against:
	// image_limits {per_minute, per_day} on keys, key_image_usage in state,
	// and image_limits omitted when there is no override.
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", ImageLimits: &ImageLimitConfig{PerMinute: 2, PerDay: 3}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	data, err := json.Marshal(kp)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	var keyJSON map[string]json.RawMessage
	if err := json.Unmarshal(data, &keyJSON); err != nil {
		t.Fatalf("unmarshal key JSON: %v", err)
	}
	rawLimits, ok := keyJSON["image_limits"]
	if !ok {
		t.Fatal("key JSON missing image_limits")
	}
	var limits ImageLimitConfig
	if err := json.Unmarshal(rawLimits, &limits); err != nil {
		t.Fatalf("unmarshal image_limits: %v", err)
	}
	if limits.PerMinute != 2 || limits.PerDay != 3 {
		t.Fatalf("image_limits JSON = %+v, want per_minute 2 per_day 3", limits)
	}

	_, plain, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey plain: %v", err)
	}
	plainData, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal plain key: %v", err)
	}
	if strings.Contains(string(plainData), "image_limits") {
		t.Fatalf("plain key JSON %s must omit image_limits", plainData)
	}

	if dec := m.ReserveImage(context.Background(), kp.ID); !dec.Allowed {
		t.Fatalf("ReserveImage = %+v, want allowed", dec)
	}
	stateData, err := json.Marshal(m.state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	var stateJSON map[string]json.RawMessage
	if err := json.Unmarshal(stateData, &stateJSON); err != nil {
		t.Fatalf("unmarshal state JSON: %v", err)
	}
	rawUsage, ok := stateJSON["key_image_usage"]
	if !ok {
		t.Fatal("state JSON missing key_image_usage")
	}
	var usage map[string]ImageUsage
	if err := json.Unmarshal(rawUsage, &usage); err != nil {
		t.Fatalf("unmarshal key_image_usage: %v", err)
	}
	if got := usage[kp.ID].Count; got != 1 {
		t.Fatalf("key_image_usage[%s] count = %d, want 1", kp.ID, got)
	}
}

func TestPendingPaymentFlow(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	// waiting_bank: pending credit does not move the balance.
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Amount: 500, Reason: "bank transfer", IdempotencyKey: "payment-1"})
	if err != nil {
		t.Fatalf("Adjust pending: %v", err)
	}
	if pending.Type != EntryPending || pending.Status != PaymentPending {
		t.Fatalf("pending entry = %+v", pending)
	}
	if bal, _ := m.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance with pending credit = %d, want 0", bal)
	}
	// The key is effectively blocked while unpaid.
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); dec.Allowed || dec.Code != CodeInsufficient {
		t.Fatalf("Evaluate while pending = %+v", dec)
	}

	// Marked paid: credit lands.
	pay, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentPaid, "bank", "confirmed", "payment-paid")
	if err != nil {
		t.Fatalf("SetPaymentStatus paid: %v", err)
	}
	if pay.Type != EntryPayment || pay.Status != PaymentPaid || pay.Amount != 500 || pay.Resolves != pending.ID {
		t.Fatalf("payment entry = %+v", pay)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500 {
		t.Fatalf("balance after paid = %d, want 500", bal)
	}
	// A pending entry resolves at most once.
	if _, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentDebt, "bank", "again", "payment-conflict"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("double resolution = %v, want ErrInvalid", err)
	}

	// Debt flow: another pending credit marked debt does not credit and
	// blocks the key until rolled back.
	pending2, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Amount: 300, IdempotencyKey: "payment-2"})
	if err != nil {
		t.Fatalf("Adjust pending 2: %v", err)
	}
	if _, err := m.SetPaymentStatus(context.Background(), kp.ID, pending2.ID, PaymentDebt, "bank", "unpaid", "payment-debt"); err != nil {
		t.Fatalf("SetPaymentStatus debt: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500 {
		t.Fatalf("balance with debt = %d, want 500 (no credit)", bal)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); dec.Allowed || dec.Code != CodeDebt {
		t.Fatalf("Evaluate with debt = %+v", dec)
	}
	// Rolling back the debt payment clears the block.
	entries := m.Ledger(kp.ID)
	var debtEntryID string
	for _, e := range entries {
		if e.Type == EntryPayment && e.Status == PaymentDebt {
			debtEntryID = e.ID
		}
	}
	if _, err := m.Rollback(context.Background(), kp.ID, debtEntryID, "admin", "reconciled", "rollback-debt"); err != nil {
		t.Fatalf("Rollback debt: %v", err)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); !dec.Allowed {
		t.Fatalf("Evaluate after debt rollback = %+v, want allowed", dec)
	}
}

func TestUsageSummaryAndRate(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 10_000, IdempotencyKey: "summary-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	rateEntry, err := m.SetRate(context.Background(), Rate{PerToken: 0.5}, "admin", "v2")
	if err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	if rateEntry.Type != EntryRate || rateEntry.RateVersion != 1 {
		t.Fatalf("rate entry = %+v", rateEntry)
	}
	if rate := m.GetRate(); rate.Version != 1 || rate.PerToken != 0.5 {
		t.Fatalf("GetRate = %+v", rate)
	}
	if cost := m.costLocked(1000); cost != 500 {
		t.Fatalf("cost(1000 tokens @0.5) = %d, want 500", cost)
	}

	if _, dec := m.Reserve(context.Background(), RequestMeta{RawKey: secret, Generate: true}, 2000); !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "r1", TotalTokens: 1000, ImageCount: 2, Generate: true}); err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "r2", TotalTokens: 500, Generate: true}); err != nil {
		t.Fatalf("SettleUsage r2: %v", err)
	}
	// A rate entry must never be rolled back.
	for _, e := range m.Ledger("") {
		if e.Type == EntryRate {
			if _, err := m.Rollback(context.Background(), "", e.ID, "a", "x", "rollback-rate"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("rollback of rate entry = %v, want ErrInvalid", err)
			}
		}
	}

	sum := m.UsageSummary(kp.ID, "all")
	if sum.Requests != 2 || sum.TotalTokens != 1500 || sum.TotalImages != 2 || sum.TotalSpend != 750 || sum.TotalCredits != 10_000 {
		t.Fatalf("UsageSummary = %+v", sum)
	}
	if sum.TotalVNDSpend != sum.TotalSpend || sum.TotalVNDCredits != sum.TotalCredits {
		t.Fatalf("UsageSummary VND totals = %+v, want to mirror credit totals", sum)
	}
	if sum.PendingBank != 0 || sum.Debt != 0 {
		t.Fatalf("UsageSummary pending/debt = %d/%d, want 0/0", sum.PendingBank, sum.Debt)
	}
	if sumToday := m.UsageSummary(kp.ID, "today"); sumToday.Requests != 2 {
		t.Fatalf("UsageSummary today = %+v", sumToday)
	}
}

func TestPersistenceRoundtripAndChecksum(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k", Models: []string{"gpt-4o", "claude-3-5-sonnet"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 500, IdempotencyKey: "persistence-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.5}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	k2, ok := m2.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after reload")
	}
	if k2.Digest != kp.Digest || k2.Owner != "owner" || len(k2.Models) != 2 || k2.Models[1] != "claude-3-5-sonnet" {
		t.Fatalf("policy not restored: %+v", k2)
	}
	if !VerifyKey(m.secret, secret, k2.Digest) {
		t.Fatal("secret no longer verifies after reload")
	}
	if bal, _ := m2.Balance(kp.ID); bal != 500 {
		t.Fatalf("balance after reload = %d, want 500", bal)
	}
	if rate := m2.GetRate(); rate.PerToken != 0.5 || rate.Version != 1 {
		t.Fatalf("rate after reload = %+v", rate)
	}

	// Tampering with the file must fail closed.
	data, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	data[len(data)/2] ^= 0xff
	if err := os.WriteFile(m.path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := m2.Load(context.Background()); err == nil {
		t.Fatal("tampered state file loaded successfully; must fail closed")
	}

	// A file written under a different secret must also fail closed.
	other, err := NewManager(filepath.Join(t.TempDir(), "key-policy-state.json"), WithSecret([]byte("another-secret-0123456789abcdef")))
	if err != nil {
		t.Fatalf("NewManager other: %v", err)
	}
	if err := other.Load(context.Background()); err != nil {
		t.Fatalf("Load other: %v", err)
	}
	if _, err := other.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate other: %v", err)
	}
	otherWrong, err := NewManager(other.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager otherWrong: %v", err)
	}
	if err := otherWrong.Load(context.Background()); err == nil {
		t.Fatal("state opened with the wrong secret; must fail closed")
	}
}

func TestSecretSidecarCreation(t *testing.T) {
	t.Setenv(SecretEnvName, "")
	t.Setenv(SecretEnvNameLower, "")
	dir := t.TempDir()
	statePath := filepath.Join(dir, "key-policy-state.json")

	m, err := NewManager(statePath)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	secretPath := statePath + ".secret"
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatalf("secret sidecar not created: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("secret sidecar mode = %o, want 600", perm)
	}

	// A second manager reuses the same secret: the key still authenticates.
	m2, err := NewManager(statePath)
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if k, ok := m2.Authenticate(secret); !ok || k.ID != kp.ID {
		t.Fatalf("Authenticate after reload with sidecar secret = %+v, %v", k, ok)
	}
}

func TestSoftDelete(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "delete-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	deleted, err := m.DeleteKey(context.Background(), kp.ID, "admin", "compromised")
	if err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if deleted.DeletedAt == nil {
		t.Fatal("DeleteKey must soft-delete (set DeletedAt)")
	}
	// The secret stops authenticating immediately.
	if _, ok := m.Authenticate(secret); ok {
		t.Fatal("deleted key still authenticates")
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret}); dec.Allowed || dec.Code != CodeInvalidKey {
		t.Fatalf("Evaluate deleted key = %+v", dec)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 1, IdempotencyKey: "delete-after-delete"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Adjust deleted key = %v, want ErrNotFound", err)
	}
	// History and the tombstone remain for audit.
	if _, ok := m.GetKey(kp.ID); !ok {
		t.Fatal("GetKey must still return soft-deleted keys")
	}
	if n := len(m.Ledger(kp.ID)); n != 1 {
		t.Fatalf("ledger entries after delete = %d, want 1", n)
	}
}

func TestSetRateDisplayPair(t *testing.T) {
	m := newTestManager(t)
	entry, err := m.SetRate(context.Background(), Rate{PerToken: 0.2, Tokens: 1_000_000, VND: 200_000}, "admin", "bundle v1")
	if err != nil {
		t.Fatalf("SetRate with pair: %v", err)
	}
	if entry.Type != EntryRate || entry.RateVersion != 1 {
		t.Fatalf("rate entry = %+v", entry)
	}
	if rate := m.GetRate(); rate.Version != 1 || rate.PerToken != 0.2 || rate.Tokens != 1_000_000 || rate.VND != 200_000 {
		t.Fatalf("GetRate = %+v, want snapshot with tokens/vnd pair", rate)
	}
	// The display pair rides along in state and survives a reload.
	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	if rate := m2.GetRate(); rate.Tokens != 1_000_000 || rate.VND != 200_000 {
		t.Fatalf("rate after reload = %+v, want pair preserved", rate)
	}
	// Rates without a pair stay pair-less.
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate bare: %v", err)
	}
	if rate := m.GetRate(); rate.Tokens != 0 || rate.VND != 0 {
		t.Fatalf("bare rate snapshot = %+v, want zero pair", rate)
	}
	// A one-sided pair is rejected.
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0, Tokens: 1_000_000}, "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetRate tokens-only = %v, want ErrInvalid", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0, VND: 200_000}, "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetRate vnd-only = %v, want ErrInvalid", err)
	}
}

func TestTokenPresetTopUp(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.5, Tokens: 1_000_000, VND: 500_000}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}

	// Token presets convert through the active rate and record the version.
	top, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Tokens: 1_000_000, Reason: "preset", IdempotencyKey: "preset-1"})
	if err != nil {
		t.Fatalf("Adjust tokens: %v", err)
	}
	if top.Type != EntryTopUp || top.Amount != 500_000 || top.Tokens != 1_000_000 || top.RateVersion != 1 {
		t.Fatalf("token top-up entry = %+v, want amount 500000 tokens 1000000 rate v1", top)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500_000 {
		t.Fatalf("balance after token top-up = %d, want 500000", bal)
	}

	// A pending token top-up records the same metadata and credits on paid.
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Tokens: 2_000_000, IdempotencyKey: "preset-2"})
	if err != nil {
		t.Fatalf("Adjust pending tokens: %v", err)
	}
	if pending.Type != EntryPending || pending.Amount != 1_000_000 || pending.Tokens != 2_000_000 || pending.RateVersion != 1 {
		t.Fatalf("pending token entry = %+v", pending)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500_000 {
		t.Fatalf("balance with pending token credit = %d, want 500000", bal)
	}
	pay, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentPaid, "bank", "", "preset-paid")
	if err != nil {
		t.Fatalf("SetPaymentStatus: %v", err)
	}
	if pay.Amount != 1_000_000 || pay.Tokens != 2_000_000 || pay.RateVersion != 1 {
		t.Fatalf("paid payment = %+v, want copied tokens/rate metadata", pay)
	}

	// Without an active rate a token top-up cannot be priced.
	m3 := newTestManager(t)
	_, kp3, err := m3.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m3.Adjust(context.Background(), kp3.ID, AdjustRequest{Kind: "add", Tokens: 100, IdempotencyKey: "no-rate"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token top-up without rate = %v, want ErrInvalid", err)
	}

	// Ambiguous or negative sources are rejected.
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, Tokens: 100, IdempotencyKey: "both"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("amount+tokens = %v, want ErrInvalid", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Tokens: -5, IdempotencyKey: "neg"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("negative tokens = %v, want ErrInvalid", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", IdempotencyKey: "none"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no source = %v, want ErrInvalid", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "subtract", Tokens: 100, IdempotencyKey: "sub-tokens"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("subtract with tokens = %v, want ErrInvalid", err)
	}

	// Repeating the same idempotency key with the exact same payload returns
	// the original entry; a different payload on the same key is a conflict
	// (covered by TestAdjustIdempotencyRejectsMismatchedReplay).
	again, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Tokens: 1_000_000, IdempotencyKey: "preset-1"})
	if err != nil {
		t.Fatalf("idempotent re-Adjust: %v", err)
	}
	if again.ID != top.ID || again.Amount != 500_000 {
		t.Fatalf("idempotent replay = %+v, want original %s", again, top.ID)
	}
}

func TestManualVNDTopUp(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 2.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	top, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", VND: 150_000, IdempotencyKey: "vnd-1"})
	if err != nil {
		t.Fatalf("Adjust vnd: %v", err)
	}
	// Amount is the VND figure directly; tokens are estimated at the rate.
	if top.Amount != 150_000 || top.Tokens != 75_000 || top.RateVersion != 1 {
		t.Fatalf("vnd top-up = %+v, want amount 150000 tokens 75000 rate v1", top)
	}
	if bal, _ := m.Balance(kp.ID); bal != 150_000 {
		t.Fatalf("balance after vnd top-up = %d, want 150000", bal)
	}
	// Pending VND top-ups carry the same estimate and land on paid.
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", VND: 50_000, IdempotencyKey: "vnd-2"})
	if err != nil {
		t.Fatalf("Adjust pending vnd: %v", err)
	}
	if pending.Amount != 50_000 || pending.Tokens != 25_000 || pending.RateVersion != 1 {
		t.Fatalf("pending vnd entry = %+v", pending)
	}
	pay, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentPaid, "bank", "", "vnd-paid")
	if err != nil {
		t.Fatalf("SetPaymentStatus: %v", err)
	}
	if pay.Amount != 50_000 || pay.Tokens != 25_000 || pay.RateVersion != 1 {
		t.Fatalf("paid vnd payment = %+v", pay)
	}

	// Without a rate the VND amount still lands; only the token estimate is absent.
	m2 := newTestManager(t)
	_, kp2, err := m2.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	top2, err := m2.Adjust(context.Background(), kp2.ID, AdjustRequest{Kind: "add", VND: 10_000, IdempotencyKey: "vnd-norate"})
	if err != nil {
		t.Fatalf("Adjust vnd without rate: %v", err)
	}
	if top2.Amount != 10_000 || top2.Tokens != 0 || top2.RateVersion != 0 {
		t.Fatalf("vnd top-up without rate = %+v, want amount only", top2)
	}
}

func TestPaymentCopiesTokenMetadata(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Tokens: 1000, IdempotencyKey: "pay-1"})
	if err != nil {
		t.Fatalf("Adjust pending: %v", err)
	}

	// Debt: zero-credit entry, but the token/rate metadata is copied.
	debt, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentDebt, "bank", "unpaid", "pay-debt")
	if err != nil {
		t.Fatalf("SetPaymentStatus debt: %v", err)
	}
	if debt.Type != EntryPayment || debt.Status != PaymentDebt || debt.Amount != 0 || debt.Tokens != 1000 || debt.RateVersion != 1 {
		t.Fatalf("debt payment = %+v, want zero-credit with copied metadata", debt)
	}
	if bal, _ := m.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance with debt = %d, want 0", bal)
	}
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); dec.Allowed || dec.Code != CodeDebt {
		t.Fatalf("Evaluate with debt = %+v, want blocked", dec)
	}

	// Rejected: zero-credit, metadata copied, key not blocked, no credit.
	pending2, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Tokens: 500, IdempotencyKey: "pay-2"})
	if err != nil {
		t.Fatalf("Adjust pending 2: %v", err)
	}
	rej, err := m.SetPaymentStatus(context.Background(), kp.ID, pending2.ID, PaymentRejected, "bank", "cancelled", "pay-rej")
	if err != nil {
		t.Fatalf("SetPaymentStatus rejected: %v", err)
	}
	if rej.Type != EntryPayment || rej.Status != PaymentRejected || rej.Amount != 0 || rej.Tokens != 500 || rej.RateVersion != 1 {
		t.Fatalf("rejected payment = %+v, want zero-credit with copied metadata", rej)
	}
	if bal, _ := m.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance after rejection = %d, want 0", bal)
	}
	// Debt still blocks; a rejection is not debt.
	if dec := m.Evaluate(RequestMeta{RawKey: secret, Generate: true}); dec.Allowed || dec.Code != CodeDebt {
		t.Fatalf("Evaluate with debt + rejection = %+v, want debt block", dec)
	}

	// A resolved pending resolves at most once, regardless of status.
	if _, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentPaid, "a", "", "pay-twice"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("double resolution = %v, want ErrInvalid", err)
	}
	if _, err := m.SetPaymentStatus(context.Background(), kp.ID, pending2.ID, PaymentPaid, "a", "", "pay-twice-2"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("double resolution 2 = %v, want ErrInvalid", err)
	}
}

func TestTokenTopUpRollback(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.25}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	top, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Tokens: 400_000, IdempotencyKey: "rollback-tokens"})
	if err != nil {
		t.Fatalf("Adjust tokens: %v", err)
	}
	if top.Amount != 100_000 {
		t.Fatalf("token top-up amount = %d, want 100000", top.Amount)
	}
	if bal, _ := m.Balance(kp.ID); bal != 100_000 {
		t.Fatalf("balance = %d, want 100000", bal)
	}
	rb, err := m.Rollback(context.Background(), kp.ID, top.ID, "admin", "correction", "rb-tokens")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Amount != -100_000 || rb.RollsBack != top.ID {
		t.Fatalf("rollback entry = %+v, want -100000 compensating %s", rb, top.ID)
	}
	if bal, _ := m.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance after rollback = %d, want 0", bal)
	}
}

func TestUsageSummaryWindowsAndTotals(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	backdate := func(entryID string, days int) {
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := range m.state.Ledger {
			if m.state.Ledger[i].ID == entryID {
				m.state.Ledger[i].CreatedAt = time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
			}
		}
	}

	// 35d ago: an old top-up, visible only in "all".
	old, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 10_000, IdempotencyKey: "win-old"})
	if err != nil {
		t.Fatalf("Adjust old: %v", err)
	}
	backdate(old.ID, 35)
	// 10d ago: a spend, visible in "all" and "30d".
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "win-r1", TotalTokens: 1000, Generate: true}); err != nil {
		t.Fatalf("SettleUsage r1: %v", err)
	}
	r1, ok := m.spendEntryLocked("win-r1")
	if !ok {
		t.Fatal("spend entry win-r1 missing")
	}
	backdate(r1.ID, 10)
	// 2d ago: an unresolved pending credit and a debt payment (2d, not 3d,
	// so the entries stay inside the trailing 3d window boundary).
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", VND: 5000, IdempotencyKey: "win-pending"})
	if err != nil {
		t.Fatalf("Adjust pending: %v", err)
	}
	backdate(pending.ID, 2)
	pending2, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", VND: 3000, IdempotencyKey: "win-debt"})
	if err != nil {
		t.Fatalf("Adjust pending 2: %v", err)
	}
	backdate(pending2.ID, 2)
	debt, err := m.SetPaymentStatus(context.Background(), kp.ID, pending2.ID, PaymentDebt, "bank", "", "win-debt-resolve")
	if err != nil {
		t.Fatalf("SetPaymentStatus debt: %v", err)
	}
	backdate(debt.ID, 2)
	// Now: a paid payment and a fresh spend.
	paidPending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", VND: 2000, IdempotencyKey: "win-paid"})
	if err != nil {
		t.Fatalf("Adjust pending 3: %v", err)
	}
	if _, err := m.SetPaymentStatus(context.Background(), kp.ID, paidPending.ID, PaymentPaid, "bank", "", "win-paid-resolve"); err != nil {
		t.Fatalf("SetPaymentStatus paid: %v", err)
	}
	if _, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "win-r2", TotalTokens: 500, Generate: true}); err != nil {
		t.Fatalf("SettleUsage r2: %v", err)
	}

	all := m.UsageSummary(kp.ID, "all")
	if all.Requests != 2 || all.TotalTokens != 1500 || all.TotalSpend != 1500 || all.TotalVNDSpend != all.TotalSpend {
		t.Fatalf("all summary = %+v", all)
	}
	if all.TotalCredits != 12_000 || all.TotalVNDCredits != all.TotalCredits {
		t.Fatalf("all credits = %+v", all)
	}
	if all.PendingBank != 5000 || all.Debt != 3000 {
		t.Fatalf("all pending/debt = %d/%d, want 5000/3000", all.PendingBank, all.Debt)
	}

	d30 := m.UsageSummary(kp.ID, "30d")
	if d30.Requests != 2 || d30.TotalCredits != 2000 || d30.PendingBank != 5000 || d30.Debt != 3000 {
		t.Fatalf("30d summary = %+v (old 10k top-up excluded)", d30)
	}

	d7 := m.UsageSummary(kp.ID, "7d")
	if d7.Requests != 1 || d7.TotalTokens != 500 || d7.TotalSpend != 500 || d7.TotalCredits != 2000 || d7.PendingBank != 5000 || d7.Debt != 3000 {
		t.Fatalf("7d summary = %+v", d7)
	}

	d3 := m.UsageSummary(kp.ID, "3d")
	if d3.Requests != 1 || d3.TotalTokens != 500 || d3.TotalCredits != 2000 || d3.PendingBank != 5000 || d3.Debt != 3000 {
		t.Fatalf("3d summary = %+v", d3)
	}

	d1 := m.UsageSummary(kp.ID, "1d")
	if d1.Requests != 1 || d1.TotalTokens != 500 || d1.TotalCredits != 2000 || d1.PendingBank != 0 || d1.Debt != 0 {
		t.Fatalf("1d summary = %+v", d1)
	}

	today := m.UsageSummary(kp.ID, "today")
	if today.Requests != 1 || today.TotalCredits != 2000 {
		t.Fatalf("today summary = %+v", today)
	}

	// Unknown windows return an empty summary.
	if unknown := m.UsageSummary(kp.ID, "forever"); unknown.Requests != 0 || unknown.Window != "forever" {
		t.Fatalf("unknown window = %+v", unknown)
	}
	// Debt disappears once rolled back.
	if _, err := m.Rollback(context.Background(), kp.ID, debt.ID, "admin", "reconciled", "win-rb-debt"); err != nil {
		t.Fatalf("Rollback debt: %v", err)
	}
	if after := m.UsageSummary(kp.ID, "all"); after.Debt != 0 || after.PendingBank != 5000 {
		t.Fatalf("summary after debt rollback = %+v, want debt 0", after)
	}
}

func TestPatchKeyNegativeImageLimitsAreAtomic(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "before", Models: []string{"gpt-4o"}})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	newOwner := "patched"
	newName := "after"
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{
		Owner:       &newOwner,
		Name:        &newName,
		Models:      []string{"claude-3-5-sonnet"},
		ImageLimits: &ImageLimitConfig{PerMinute: -1},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("patch with negative image limit = %v, want ErrInvalid", err)
	}
	got, ok := m.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after rejected patch")
	}
	if got.Owner != "owner" || got.Name != "before" || len(got.Models) != 1 || got.Models[0] != "gpt-4o" || got.ImageLimits != nil {
		t.Fatalf("rejected patch mutated policy in memory: %+v", got)
	}
	// The rejection must not leak into later persisted mutations.
	persisted := "unrelated"
	if _, err := m.PatchKey(context.Background(), kp.ID, KeyPatch{Name: &persisted}); err != nil {
		t.Fatalf("unrelated PatchKey: %v", err)
	}
	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	got, ok = m2.GetKey(kp.ID)
	if !ok {
		t.Fatal("key missing after reload")
	}
	if got.Owner != "owner" || got.Name != "unrelated" || len(got.Models) != 1 || got.Models[0] != "gpt-4o" || got.ImageLimits != nil {
		t.Fatalf("rejected patch leaked into persisted state: %+v", got)
	}
}

func TestFractionalRateChargesMinimumCredit(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "fractional-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.1}, "", ""); err != nil {
		t.Fatalf("SetRate: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "frac-1", Model: "gpt-4o", Generate: true}
	res, dec := m.Reserve(context.Background(), meta, 1)
	if !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	if res.Amount != -1 {
		t.Fatalf("reservation amount = %d, want -1 (1 token @0.1 must charge at least 1 credit)", res.Amount)
	}
	spend, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "frac-1", Model: "gpt-4o", TotalTokens: 1, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if spend.Amount != -1 {
		t.Fatalf("settled spend = %d, want -1 (positive tokens must charge at least 1 credit)", spend.Amount)
	}
	if bal, _ := m.Balance(kp.ID); bal != 99 {
		t.Fatalf("balance = %d, want 99 (100 - 1)", bal)
	}
}

func TestAdjustIdempotencyRejectsMismatchedReplay(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	original, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "idem-1"})
	if err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	// An exact retry returns the original entry without charging twice.
	retry, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 100, IdempotencyKey: "idem-1"})
	if err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	if retry.ID != original.ID {
		t.Fatalf("exact retry returned %s, want original %s", retry.ID, original.ID)
	}
	if bal, _ := m.Balance(kp.ID); bal != 100 {
		t.Fatalf("balance after exact retry = %d, want 100", bal)
	}
	// The same key with a different kind is a conflict, not a replay.
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "subtract", Amount: 100, IdempotencyKey: "idem-1"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replay with different kind = %v, want ErrInvalid", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 100 {
		t.Fatalf("balance after kind-conflict replay = %d, want 100", bal)
	}
	// A different monetary payload is also a conflict.
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 50, IdempotencyKey: "idem-1"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replay with different amount = %v, want ErrInvalid", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 100 {
		t.Fatalf("balance after payload-conflict replay = %d, want 100", bal)
	}
	if entries := m.Ledger(kp.ID); len(entries) != 1 {
		t.Fatalf("ledger after replays = %d entries, want 1", len(entries))
	}

	// Token-priced top-ups match on the exact token payload, and an exact
	// retry stays idempotent even after the rate moves.
	_, kp2, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k-tokens"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 0.5}, "", ""); err != nil {
		t.Fatalf("SetRate v1: %v", err)
	}
	tokenTop, err := m.Adjust(context.Background(), kp2.ID, AdjustRequest{Kind: "add", Tokens: 1_000_000, IdempotencyKey: "idem-tokens"})
	if err != nil {
		t.Fatalf("Adjust tokens: %v", err)
	}
	if tokenTop.Amount != 500_000 {
		t.Fatalf("token top-up amount = %d, want 500000", tokenTop.Amount)
	}
	// A rate change must not break the idempotent retry: the original
	// pricing (500000) is returned, not a re-priced entry.
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1.0}, "", ""); err != nil {
		t.Fatalf("SetRate v2: %v", err)
	}
	exact, err := m.Adjust(context.Background(), kp2.ID, AdjustRequest{Kind: "add", Tokens: 1_000_000, IdempotencyKey: "idem-tokens"})
	if err != nil {
		t.Fatalf("exact token retry after rate change: %v", err)
	}
	if exact.ID != tokenTop.ID || exact.Amount != 500_000 {
		t.Fatalf("exact token retry = %+v, want original %s priced 500000", exact, tokenTop.ID)
	}
	if bal, _ := m.Balance(kp2.ID); bal != 500_000 {
		t.Fatalf("balance after exact token retry = %d, want 500000", bal)
	}
	// A different positive token payload is a conflict, not a replay.
	if _, err := m.Adjust(context.Background(), kp2.ID, AdjustRequest{Kind: "add", Tokens: 2_000_000, IdempotencyKey: "idem-tokens"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replay with different tokens = %v, want ErrInvalid", err)
	}
	if bal, _ := m.Balance(kp2.ID); bal != 500_000 {
		t.Fatalf("balance after tokens-conflict replay = %d, want 500000", bal)
	}
	if entries := m.Ledger(kp2.ID); len(entries) != 1 {
		t.Fatalf("ledger after tokens replays = %d entries, want 1", len(entries))
	}
}

func TestSettlementUsesReservationRateSnapshot(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 200, IdempotencyKey: "snap-balance"}); err != nil {
		t.Fatalf("Adjust: %v", err)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 1}, "", ""); err != nil {
		t.Fatalf("SetRate v1: %v", err)
	}
	meta := RequestMeta{RawKey: secret, RequestID: "rate-snap", Model: "gpt-4o", Generate: true}
	res, dec := m.Reserve(context.Background(), meta, 50)
	if !dec.Allowed {
		t.Fatalf("Reserve: %+v", dec)
	}
	if res.Amount != -50 {
		t.Fatalf("reservation amount = %d, want -50 (50 tokens @1)", res.Amount)
	}
	if _, err := m.SetRate(context.Background(), Rate{PerToken: 2}, "", ""); err != nil {
		t.Fatalf("SetRate v2: %v", err)
	}
	spend, err := m.SettleUsage(context.Background(), UsageMeta{RawKey: secret, RequestID: "rate-snap", Model: "gpt-4o", TotalTokens: 50, Generate: true})
	if err != nil {
		t.Fatalf("SettleUsage: %v", err)
	}
	if spend.Amount != -50 {
		t.Fatalf("settled spend = %d, want -50 at the reservation rate (1), not the new rate (2)", spend.Amount)
	}
	if spend.RateVersion != 1 {
		t.Fatalf("spend rate version = %d, want 1 (the reserved rate)", spend.RateVersion)
	}
	if bal, _ := m.Balance(kp.ID); bal != 150 {
		t.Fatalf("balance = %d, want 150 (200 - 50)", bal)
	}
}

func TestAdjustOverflowRejected(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: 1, IdempotencyKey: "seed-1"}); err != nil {
		t.Fatalf("Adjust seed: %v", err)
	}
	if _, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "add", Amount: math.MaxInt64, IdempotencyKey: "overflow"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Adjust MaxInt64 onto balance 1 = %v, want ErrInvalid", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 1 {
		t.Fatalf("balance after rejected overflow = %d, want 1", bal)
	}
	if entries := m.Ledger(kp.ID); len(entries) != 1 {
		t.Fatalf("ledger after rejected overflow = %d entries, want 1", len(entries))
	}
}

func TestLoadRejectsOverflowingLedger(t *testing.T) {
	m := newTestManager(t)
	state := State{
		Version: StateVersion,
		Ledger: []LedgerEntry{
			{ID: "a", KeyID: "k1", Type: EntryTopUp, Amount: math.MaxInt64},
			{ID: "b", KeyID: "k1", Type: EntryTopUp, Amount: 2},
		},
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	data, err := json.Marshal(persistedFile{
		Checksum: hex.EncodeToString(hmacSHA256(m.secret, stateJSON)),
		State:    stateJSON,
	})
	if err != nil {
		t.Fatalf("marshal persisted file: %v", err)
	}
	if err := os.WriteFile(m.path, data, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := m.Load(context.Background()); err == nil {
		t.Fatal("Load accepted a signed ledger that overflows int64 balance, want error")
	}
}

func TestRollbackRejectsResolvedPendingEntry(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pending, err := m.Adjust(context.Background(), kp.ID, AdjustRequest{Kind: "pending", Amount: 500, IdempotencyKey: "rb-pending"})
	if err != nil {
		t.Fatalf("Adjust pending: %v", err)
	}
	pay, err := m.SetPaymentStatus(context.Background(), kp.ID, pending.ID, PaymentPaid, "bank", "confirmed", "rb-pay")
	if err != nil {
		t.Fatalf("SetPaymentStatus paid: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500 {
		t.Fatalf("balance after paid = %d, want 500", bal)
	}
	// The resolved pending entry cannot be rolled back directly: the
	// resolution entry is the rollback target.
	if _, err := m.Rollback(context.Background(), kp.ID, pending.ID, "admin", "oops", "rb-direct"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rollback of resolved pending = %v, want ErrInvalid", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 500 {
		t.Fatalf("balance after rejected rollback = %d, want 500", bal)
	}
	if entries := m.Ledger(kp.ID); len(entries) != 2 {
		t.Fatalf("ledger after rejected rollback = %d entries, want 2", len(entries))
	}
	// Rolling back the resolution entry compensates the paid credit.
	if _, err := m.Rollback(context.Background(), kp.ID, pay.ID, "admin", "reconciled", "rb-resolution"); err != nil {
		t.Fatalf("rollback of resolution entry: %v", err)
	}
	if bal, _ := m.Balance(kp.ID); bal != 0 {
		t.Fatalf("balance after resolution rollback = %d, want 0", bal)
	}
}
