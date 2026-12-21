//go:build !windows

package server

import "os/exec"

func OpenIsolatedBrowser(targetURL string, _ bool) {
	_ = exec.Command("xdg-open", targetURL).Start()
}

func OpenFolder(dir string) error {
	return exec.Command("xdg-open", dir).Start()
}
