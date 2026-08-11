package keypolicy

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// addLegacyKey injects a key the way production imports did before copy
// support: digest and preview only, no secret ciphertext.
func addLegacyKey(t *testing.T, m *Manager, rawKey, owner string) Key {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	kp := &Key{
		ID: newID(), Owner: owner, Name: "legacy", Enabled: true,
		Digest: DigestKey(m.secret, rawKey), Preview: PreviewKey(rawKey),
		CreatedAt: now, UpdatedAt: now,
	}
	m.state.Keys = append(m.state.Keys, kp)
	m.balances[kp.ID] = 0
	if err := m.saveLocked(); err != nil {
		t.Fatalf("save legacy key: %v", err)
	}
	return cloneKey(kp)
}

func TestCopyKeyReturnsSecretAfterReload(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	got, gotKey, available, err := m.CopyKey(context.Background(), kp.ID)
	if err != nil || !available {
		t.Fatalf("CopyKey = available %v err %v, want available true", available, err)
	}
	if got != secret {
		t.Fatalf("CopyKey secret = %q, want %q", got, secret)
	}
	if gotKey.ID != kp.ID || gotKey.Digest != kp.Digest {
		t.Fatalf("CopyKey key = %+v, want policy of %+v", gotKey, kp)
	}

	// The ciphertext must survive a restart: a fresh manager over the same
	// state file recovers the same secret.
	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	got, _, available, err = m2.CopyKey(context.Background(), kp.ID)
	if err != nil || !available {
		t.Fatalf("CopyKey after reload = available %v err %v, want available true", available, err)
	}
	if got != secret {
		t.Fatalf("CopyKey after reload secret = %q, want %q", got, secret)
	}
}

func TestCopyKeyAfterReissueReturnsNewSecretAndOldStopsWorking(t *testing.T) {
	m := newTestManager(t)
	oldSecret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	newSecret, _, err := m.Reissue(context.Background(), kp.ID)
	if err != nil {
		t.Fatalf("Reissue: %v", err)
	}
	if newSecret == oldSecret {
		t.Fatal("reissue must mint a fresh secret")
	}
	got, _, available, err := m.CopyKey(context.Background(), kp.ID)
	if err != nil || !available {
		t.Fatalf("CopyKey after reissue = available %v err %v, want available true", available, err)
	}
	if got != newSecret {
		t.Fatalf("CopyKey after reissue secret = %q, want the reissued secret", got)
	}
	if got == oldSecret {
		t.Fatal("CopyKey after reissue still returns the old secret")
	}
	if _, ok := m.Authenticate(oldSecret); ok {
		t.Fatal("old secret still authenticates after reissue")
	}
	if _, ok := m.Authenticate(newSecret); !ok {
		t.Fatal("reissued secret does not authenticate")
	}
}

func TestCopyKeyLegacyUnavailableWithoutMutation(t *testing.T) {
	m := newTestManager(t)
	kp := addLegacyKey(t, m, strongKey, "legacy-owner")
	before, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatalf("read state before: %v", err)
	}

	secret, gotKey, available, err := m.CopyKey(context.Background(), kp.ID)
	if err != nil {
		t.Fatalf("CopyKey legacy: unexpected error %v", err)
	}
	if available || secret != "" {
		t.Fatalf("CopyKey legacy = available %v secret %q, want unavailable", available, secret)
	}
	if gotKey.Digest != kp.Digest {
		t.Fatalf("CopyKey legacy key digest = %q, want %q", gotKey.Digest, kp.Digest)
	}

	// No mutation: the persisted state bytes are untouched and the digest
	// still verifies the original key.
	after, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatalf("read state after: %v", err)
	}
	if string(after) != string(before) {
		t.Fatal("CopyKey on a legacy row mutated the persisted state")
	}
	if !VerifyKey(m.secret, strongKey, kp.Digest) {
		t.Fatal("legacy digest no longer verifies its key")
	}

	// Old states still load: a reloaded manager sees the same legacy row.
	m2, err := NewManager(m.path, WithSecret(m.secret))
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if err := m2.Load(context.Background()); err != nil {
		t.Fatalf("Load reload: %v", err)
	}
	_, _, available, err = m2.CopyKey(context.Background(), kp.ID)
	if err != nil || available {
		t.Fatalf("CopyKey legacy after reload = available %v err %v, want unavailable", available, err)
	}
}

func TestCopyKeyDecryptFailureFailsClosed(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Tamper with the ciphertext in memory and persist it, simulating a
	// corrupt or partially rewritten ciphertext that still passes the state
	// checksum.
	m.mu.Lock()
	corrupt := kp.SecretCiphertext
	last := len(corrupt) - 1
	flipped := byte('A')
	if corrupt[last] == flipped {
		flipped = 'B'
	}
	corrupt = corrupt[:last] + string(flipped)
	m.keyLocked(kp.ID).SecretCiphertext = corrupt
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("save tampered state: %v", err)
	}
	m.mu.Unlock()

	got, _, available, err := m.CopyKey(context.Background(), kp.ID)
	if available {
		t.Fatal("CopyKey with tampered ciphertext reported available")
	}
	if got != "" {
		t.Fatalf("CopyKey with tampered ciphertext leaked %q", got)
	}
	if err == nil {
		t.Fatal("CopyKey with tampered ciphertext returned no error")
	}

	// Unrecognized formats and malformed payloads fail the same way.
	original := kp.SecretCiphertext
	for _, bad := range []string{"rot13:" + original, "aesgcm1:!!!not-base64!!!", "aesgcm1:"} {
		m.mu.Lock()
		m.keyLocked(kp.ID).SecretCiphertext = bad
		m.mu.Unlock()
		if _, _, available, err := m.CopyKey(context.Background(), kp.ID); available || err == nil || !errors.Is(err, ErrInvalid) {
			t.Fatalf("CopyKey with %q = available %v err %v, want unavailable ErrInvalid", bad, available, err)
		}
	}
	m.mu.Lock()
	m.keyLocked(kp.ID).SecretCiphertext = original
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("restore state: %v", err)
	}
	m.mu.Unlock()

	// The original secret is still recoverable after restoration.
	if got, _, available, err := m.CopyKey(context.Background(), kp.ID); err != nil || !available || got != secret {
		t.Fatalf("CopyKey after restoring ciphertext = available %v err %v secret %q, want %q", available, err, got, secret)
	}
}

func TestCopyKeyRejectsCiphertextDigestMismatch(t *testing.T) {
	m := newTestManager(t)
	_, first, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "first"})
	if err != nil {
		t.Fatalf("GenerateKey first: %v", err)
	}
	secondSecret, second, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "second"})
	if err != nil {
		t.Fatalf("GenerateKey second: %v", err)
	}

	m.mu.Lock()
	m.keyLocked(first.ID).SecretCiphertext = second.SecretCiphertext
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("save swapped ciphertext: %v", err)
	}
	m.mu.Unlock()

	got, _, available, err := m.CopyKey(context.Background(), first.ID)
	if available || got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatalf("CopyKey swapped ciphertext = %q available %v err %v, want unavailable ErrInvalid", got, available, err)
	}
	if _, ok := m.Authenticate(secondSecret); !ok {
		t.Fatal("swapped test key should still authenticate its original policy")
	}
}

func TestCopyPlaintextNeverPersisted(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner", Name: "k"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	stateBytes, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if strings.Contains(string(stateBytes), secret) {
		t.Fatal("raw secret appears in the persisted state file")
	}
	if strings.Contains(kp.SecretCiphertext, secret) {
		t.Fatal("ciphertext embeds the raw secret")
	}
	if !strings.HasPrefix(kp.SecretCiphertext, copyCipherPrefix) {
		t.Fatalf("ciphertext %q lacks version prefix %q", kp.SecretCiphertext, copyCipherPrefix)
	}

	// Safe clones (GetKey, ListKeys) carry the ciphertext, never the secret.
	got, ok := m.GetKey(kp.ID)
	if !ok {
		t.Fatal("GetKey missing")
	}
	if got.SecretCiphertext != kp.SecretCiphertext {
		t.Fatalf("GetKey ciphertext = %q, want %q", got.SecretCiphertext, kp.SecretCiphertext)
	}
	listed := m.ListKeys()
	if len(listed) != 1 || listed[0].SecretCiphertext != kp.SecretCiphertext {
		t.Fatalf("ListKeys ciphertext mismatch: %+v", listed)
	}

	// A different manager secret can never decrypt the ciphertext.
	if decrypted, err := decryptSecret([]byte("some-other-secret"), kp.SecretCiphertext); err == nil {
		t.Fatalf("decrypt with wrong secret yielded %q", decrypted)
	}
	if decrypted, err := decryptSecret(m.secret, kp.SecretCiphertext); err != nil || decrypted != secret {
		t.Fatalf("decrypt with right secret = %q err %v, want %q", decrypted, err, secret)
	}
}

func TestCopyCiphertextRollsBackOnFailedSave(t *testing.T) {
	m := newTestManager(t)
	secret, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, ok := m.Authenticate(secret); !ok {
		t.Fatal("generated secret does not authenticate")
	}

	// A failed create must not leave the key or its ciphertext behind.
	fail := failStateWrites(t, m)
	if _, _, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "other"}); err == nil {
		fail()
		t.Fatal("GenerateKey with failing writes succeeded")
	}
	if keys := m.ListKeys(); len(keys) != 1 || keys[0].ID != kp.ID {
		fail()
		t.Fatalf("failed create left %d key(s), want only the original", len(keys))
	}
	fail()

	// A failed reissue must restore the previous ciphertext: the old secret
	// still copies and still authenticates.
	fail = failStateWrites(t, m)
	if _, _, err := m.Reissue(context.Background(), kp.ID); err == nil {
		fail()
		t.Fatal("Reissue with failing writes succeeded")
	}
	fail()
	got, _, available, err := m.CopyKey(context.Background(), kp.ID)
	if err != nil || !available || got != secret {
		t.Fatalf("CopyKey after failed reissue = available %v err %v secret %q, want %q", available, err, got, secret)
	}
	if _, ok := m.Authenticate(secret); !ok {
		t.Fatal("old secret stopped authenticating after a failed reissue")
	}
}

func TestCopyKeyDeletedOrAbsentReturnsNotFound(t *testing.T) {
	m := newTestManager(t)
	_, kp, err := m.GenerateKey(context.Background(), CreateKeyRequest{Owner: "owner"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, _, _, err := m.CopyKey(context.Background(), "no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CopyKey absent = %v, want ErrNotFound", err)
	}
	if _, err := m.DeleteKey(context.Background(), kp.ID, "admin", ""); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if _, _, _, err := m.CopyKey(context.Background(), kp.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CopyKey deleted = %v, want ErrNotFound", err)
	}
}
