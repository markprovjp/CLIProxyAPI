package managementasset

import _ "embed"

// accountHTML is the customer usage page served at /account.html (Caddy
// rewrites /usage to it).
//
// The vendored copy uses the .page extension so repository HTML formatters
// do not rewrite it; go:embed is extension-agnostic.
//
//go:embed account.page
var accountHTML []byte

// AccountHTML returns the immutable embedded customer usage page bytes.
func AccountHTML() []byte {
	return accountHTML
}
