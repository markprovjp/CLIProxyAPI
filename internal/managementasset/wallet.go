package managementasset

import _ "embed"

// walletHTML is the default wallet panel served when no local wallet.html override exists.
//
//go:embed wallet.html
var walletHTML []byte

// WalletHTML returns the immutable embedded wallet panel bytes.
func WalletHTML() []byte {
	return walletHTML
}
