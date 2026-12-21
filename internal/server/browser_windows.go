//go:build windows

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func findBrowserExe() (exePath string, isEdge bool) {
	candidates := []struct {
		path string
		edge bool
	}{
		{filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"), true},
		{filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"), true},
		{filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"), false},
		{filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"), false},
		{filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"), false},
	}
	for _, c := range candidates {
		if c.path != "" {
			if _, err := os.Stat(c.path); err == nil {
				return c.path, c.edge
			}
		}
	}
	return "", false
}

// OpenIsolatedBrowser launches a URL inside Edge/Chrome private mode (no disk history/cookies).
// Falls back to the system default browser if neither Edge nor Chrome is present.
func OpenIsolatedBrowser(targetURL string, appMode bool) {
	exe, isEdge := findBrowserExe()
	if exe != "" {
		var args []string
		if appMode {
			args = append(args, "--app="+targetURL, "--window-size=1260,820")
		} else {
			args = append(args, targetURL)
		}
		if isEdge {
			args = append(args, "--inprivate")
		} else {
			args = append(args, "--incognito")
		}
		args = append(args, "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--proxy-bypass-list=127.0.0.1;localhost")

		cmd := exec.Command(exe, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err == nil {
			// Do not Wait(): Edge/Chrome may hand off to an existing process and exit immediately.
			return
		}
	}

	// Fallback to default Windows browser
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

// OpenFolder opens the target backup folder in Windows Explorer.
func OpenFolder(dir string) error {
	cmd := exec.Command("explorer.exe", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Start()
}
