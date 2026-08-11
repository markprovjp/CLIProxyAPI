package access

import (
	"context"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/keypolicy"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
)

type reconcileTestProvider struct {
	id string
}

func (p reconcileTestProvider) Identifier() string { return p.id }

func (p reconcileTestProvider) Authenticate(context.Context, *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	return nil, sdkaccess.NewNotHandledError()
}

func TestReconcileProvidersKeepsWalletProviderWhenExclusivePluginActive(t *testing.T) {
	const pluginProvider = "plugin:test:auth"
	sdkaccess.UnregisterProvider(keypolicy.AccessProviderType)
	sdkaccess.UnregisterProvider(pluginProvider)
	sdkaccess.ClearExclusiveProvider()
	t.Cleanup(func() {
		sdkaccess.UnregisterProvider(keypolicy.AccessProviderType)
		sdkaccess.UnregisterProvider(pluginProvider)
		sdkaccess.ClearExclusiveProvider()
	})

	sdkaccess.RegisterProvider(keypolicy.AccessProviderType, reconcileTestProvider{id: keypolicy.AccessProviderType})
	sdkaccess.RegisterProvider(pluginProvider, reconcileTestProvider{id: pluginProvider})
	sdkaccess.SetExclusiveProvider(pluginProvider)

	providers, _, _, _, err := ReconcileProviders(nil, &config.Config{}, nil)
	if err != nil {
		t.Fatalf("ReconcileProviders: %v", err)
	}
	if len(providers) != 2 {
		t.Fatalf("providers len = %d, want 2", len(providers))
	}
	if got := identifierFromProvider(providers[0]); got != keypolicy.AccessProviderType {
		t.Fatalf("providers[0] = %q, want %q", got, keypolicy.AccessProviderType)
	}
	if got := identifierFromProvider(providers[1]); got != pluginProvider {
		t.Fatalf("providers[1] = %q, want %q", got, pluginProvider)
	}
}
