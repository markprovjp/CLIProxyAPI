package keypolicy

import (
	"context"
	"net/http"
	"strings"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
)

const AccessProviderType = "key-policy"

// AccessProvider authenticates managed proxy keys against the wallet.
type AccessProvider struct {
	manager *Manager
}

// NewAccessProvider constructs an SDK access provider backed by m.
func NewAccessProvider(m *Manager) sdkaccess.Provider {
	return &AccessProvider{manager: m}
}

func (p *AccessProvider) Identifier() string {
	return AccessProviderType
}

func (p *AccessProvider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if p == nil || p.manager == nil {
		return nil, sdkaccess.NewNotHandledError()
	}
	raw, source := presentedKey(r)
	if raw == "" {
		return nil, sdkaccess.NewNoCredentialsError()
	}

	key, ok := p.manager.Authenticate(raw)
	if !ok {
		if hasWalletKeyPrefix(raw) {
			return nil, sdkaccess.NewInvalidCredentialError()
		}
		return nil, sdkaccess.NewNotHandledError()
	}

	metadata := map[string]string{
		"policy_key_id": key.ID,
		"source":        source,
	}
	if key.Name != "" {
		metadata["policy_key_name"] = key.Name
	}
	return &sdkaccess.Result{
		Provider:  p.Identifier(),
		Principal: key.ID,
		Metadata:  metadata,
	}, nil
}

// hasWalletKeyPrefix reports whether raw is in a key namespace owned by the
// wallet: qrouter_sk_ for minted secrets and cpa_ for legacy keys. A presented
// key in one of these namespaces that does not verify is an invalid credential
// (not an unhandled key), so callers get a precise 401 instead of "Missing API
// key" once every provider has declined it. Unrelated keys stay NotHandled so
// config/plugin providers can still claim them.
func hasWalletKeyPrefix(raw string) bool {
	return strings.HasPrefix(raw, "qrouter_sk_") || strings.HasPrefix(raw, "cpa_")
}

func presentedKey(r *http.Request) (string, string) {
	if r == nil {
		return "", ""
	}
	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "bearer") {
			if token := strings.TrimSpace(parts[1]); token != "" {
				return token, "authorization"
			}
		} else if authHeader != "" {
			return authHeader, "authorization"
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Api-Key")); v != "" {
		return v, "x-api-key"
	}
	if v := strings.TrimSpace(r.Header.Get("X-Goog-Api-Key")); v != "" {
		return v, "x-goog-api-key"
	}
	return "", ""
}
