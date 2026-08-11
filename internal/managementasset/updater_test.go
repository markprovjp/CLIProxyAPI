package managementasset

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestAutoUpdateSkipReason(t *testing.T) {
	tests := []struct {
		name       string
		cfg        *config.Config
		wantReason string
		wantSkip   bool
	}{
		{
			name:       "nil config",
			cfg:        nil,
			wantReason: "config not yet available",
			wantSkip:   true,
		},
		{
			name: "cluster mode",
			cfg: &config.Config{
				Home: config.HomeConfig{Enabled: true},
			},
			wantReason: "cluster mode enabled",
			wantSkip:   true,
		},
		{
			name: "control panel disabled",
			cfg: &config.Config{
				RemoteManagement: config.RemoteManagement{DisableControlPanel: true},
			},
			wantReason: "control panel disabled",
			wantSkip:   true,
		},
		{
			name: "auto update disabled",
			cfg: &config.Config{
				RemoteManagement: config.RemoteManagement{DisableAutoUpdatePanel: true},
			},
			wantReason: "disable-auto-update-panel is enabled",
			wantSkip:   true,
		},
		{
			name:       "enabled",
			cfg:        &config.Config{},
			wantReason: "",
			wantSkip:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotReason, gotSkip := autoUpdateSkipReason(tt.cfg)
			if gotReason != tt.wantReason || gotSkip != tt.wantSkip {
				t.Fatalf("autoUpdateSkipReason() = (%q, %t), want (%q, %t)", gotReason, gotSkip, tt.wantReason, tt.wantSkip)
			}
		})
	}
}

func TestHasLocalOverrideMarker(t *testing.T) {
	t.Run("marker present near top", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "management.html")
		content := "<!doctype html>\n" + LocalOverrideMarker + "\n<html><body>local panel</body></html>"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if !hasLocalOverrideMarker(path) {
			t.Fatal("hasLocalOverrideMarker() = false, want true for marked asset")
		}
	})

	t.Run("marker absent", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "management.html")
		if err := os.WriteFile(path, []byte("<!doctype html><html>upstream panel</html>"), 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if hasLocalOverrideMarker(path) {
			t.Fatal("hasLocalOverrideMarker() = true, want false for unmarked asset")
		}
	})

	t.Run("file missing", func(t *testing.T) {
		if hasLocalOverrideMarker(filepath.Join(t.TempDir(), "management.html")) {
			t.Fatal("hasLocalOverrideMarker() = true, want false for missing asset")
		}
	})

	t.Run("marker beyond scan limit ignored", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "management.html")
		pad := strings.Repeat("x", localOverrideMarkerScanLimit)
		if err := os.WriteFile(path, []byte(pad+LocalOverrideMarker), 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if hasLocalOverrideMarker(path) {
			t.Fatal("hasLocalOverrideMarker() = true, want false when marker is beyond the scan limit")
		}
	})
}

func TestSanitizeManagementAssetPreventsRemoteMarkerFreeze(t *testing.T) {
	remote := []byte("<!doctype html>\n" + LocalOverrideMarker + "\n<html><body>remote panel</body></html>")
	sanitized, stripped := sanitizeManagementAsset(remote)
	if !stripped {
		t.Fatal("sanitizeManagementAsset() stripped = false, want true")
	}
	path := filepath.Join(t.TempDir(), managementAssetName)
	if err := os.WriteFile(path, sanitized, 0o644); err != nil {
		t.Fatalf("write sanitized asset: %v", err)
	}
	if hasLocalOverrideMarker(path) {
		t.Fatal("sanitized remote asset still carries local override marker and would freeze updates")
	}
	if !strings.Contains(string(sanitized), "remote panel") {
		t.Fatalf("sanitized remote asset lost content: %q", sanitized)
	}
}

func TestEnsureLatestManagementHTMLPreservesMarkedLocalOverride(t *testing.T) {
	staticDir := t.TempDir()
	localPath := filepath.Join(staticDir, managementAssetName)
	content := "<!doctype html>\n" + LocalOverrideMarker + "\n<html><body>local wallet panel</body></html>"
	if err := os.WriteFile(localPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write marked asset: %v", err)
	}

	// An unreachable proxy/repo would make any real sync attempt fail; the
	// marker must short-circuit before any network or write happens.
	exists := EnsureLatestManagementHTML(context.Background(), staticDir, "http://127.0.0.1:1", "https://github.com/router-for-me/Cli-Proxy-API-Management-Center")

	if !exists {
		t.Fatal("EnsureLatestManagementHTML() = false, want true: marked local asset exists")
	}
	got, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("read preserved asset: %v", err)
	}
	if string(got) != content {
		t.Fatalf("marked local asset was modified by updater:\n got %q\nwant %q", string(got), content)
	}
}
