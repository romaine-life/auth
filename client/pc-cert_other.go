//go:build !windows

package client

import "errors"

// InstallPCCert is Windows-only: PC sign-in is for the home PCs, which run Windows.
func InstallPCCert() (string, error) {
	return "", errors.New("pc-cert runs on Windows only")
}
