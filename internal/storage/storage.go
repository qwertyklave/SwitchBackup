package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const BackupFolderName = "Switch Yedek"

var (
	illegalFileChars = regexp.MustCompile(`[\\/:*?"<>|\x00-\x1f]`)
	multiSpaceOrDash = regexp.MustCompile(`\s+`)

	hostnamePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?im)^\s*hostname\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*$`),
		regexp.MustCompile(`(?im)^\s*sysname\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*$`),
		regexp.MustCompile(`(?im)^\s*snmp-server\s+sysname\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*$`),
		regexp.MustCompile(`(?im)^\s*snmp-server\s+location\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*$`),
		regexp.MustCompile(`(?im)^config-file-header\r?\n([A-Za-z0-9][A-Za-z0-9._-]{0,63})\r?$`),
		regexp.MustCompile(`(?im)^\s*set\s+system\s+host-name\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*;?\s*$`),
		regexp.MustCompile(`(?im)^\s*host-name\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*;?\s*$`),
		regexp.MustCompile(`(?im)^\s*set\s+name="([^"\r\n]{1,64})"`),
		regexp.MustCompile(`(?im)^\s*set\s+name=([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s*$`),
		regexp.MustCompile(`(?im)^\s*system\s+name\s+"?([A-Za-z0-9][A-Za-z0-9._-]{0,63})"?\s*$`),
		regexp.MustCompile(`(?im)<sysName>\s*([^<\r\n]{1,64})\s*</sysName>`),
		regexp.MustCompile(`(?im)<hostname>\s*([^<\r\n]{1,64})\s*</hostname>`),
	}
)

// BackupDir returns "<Downloads>\Switch Yedek".
func BackupDir() (string, error) {
	dl, err := downloadsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dl, BackupFolderName), nil
}

// EnsureBackupDir creates "<Downloads>\Switch Yedek" if it does not already exist.
func EnsureBackupDir() (string, error) {
	dir, err := BackupDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("yedek klasörü oluşturulamadı: %w", err)
	}
	return dir, nil
}

// SanitizeSwitchName removes characters illegal in Windows filenames.
func SanitizeSwitchName(name string) string {
	s := strings.TrimSpace(name)
	s = strings.Trim(s, `"'`)
	s = illegalFileChars.ReplaceAllString(s, "-")
	s = multiSpaceOrDash.ReplaceAllString(s, "-")
	s = strings.Trim(s, ". -_")
	if s == "" {
		return "SWITCH"
	}
	if len(s) > 80 {
		s = s[:80]
		s = strings.TrimRight(s, ". -_")
	}
	return s
}

// NormalizeExt ensures a non-empty extension starts with '.' and contains only safe chars.
func NormalizeExt(ext string) string {
	e := strings.TrimSpace(ext)
	if e == "" {
		return ""
	}
	e = illegalFileChars.ReplaceAllString(e, "")
	e = strings.TrimSpace(e)
	if e == "" || e == "." {
		return ""
	}
	if !strings.HasPrefix(e, ".") {
		e = "." + e
	}
	// Keep extension short and clean
	if len(e) > 12 {
		return ""
	}
	return strings.ToLower(e)
}

// FormatBackupFilename builds "<SWITCH_NAME>-<DD-MM-YYYY>backup<EXT>".
func FormatBackupFilename(switchName, ext string, now time.Time) string {
	name := SanitizeSwitchName(switchName)
	dateStr := now.Format("02-01-2006")
	return fmt.Sprintf("%s-%sbackup%s", name, dateStr, NormalizeExt(ext))
}

// SaveBackup writes data to "<Downloads>\Switch Yedek\<SWITCH_NAME>-<DD-MM-YYYY>backup<EXT>".
// If that file already exists, it appends -2, -3, ... before <EXT>.
func SaveBackup(switchName, ext string, data []byte, now time.Time) (string, error) {
	dir, err := EnsureBackupDir()
	if err != nil {
		return "", err
	}
	return SaveBackupToDir(dir, switchName, ext, data, now)
}

// SaveBackupToDir writes data to the specified directory using the standard naming convention.
func SaveBackupToDir(dir, switchName, ext string, data []byte, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("yedek klasörü oluşturulamadı: %w", err)
	}

	safeName := SanitizeSwitchName(switchName)
	normExt := NormalizeExt(ext)
	dateStr := now.Format("02-01-2006")
	base := fmt.Sprintf("%s-%sbackup", safeName, dateStr)

	candidate := filepath.Join(dir, base+normExt)
	for i := 2; i < 1000; i++ {
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			break
		}
		candidate = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, normExt))
	}

	if err := os.WriteFile(candidate, data, 0600); err != nil {
		return "", fmt.Errorf("yedek dosyası yazılamadı: %w", err)
	}
	return candidate, nil
}

// ExtractHostnameFromConfig attempts to detect the switch's hostname from text configuration content.
func ExtractHostnameFromConfig(content []byte) string {
	// Skip binary data
	sample := content
	if len(sample) > 65536 {
		sample = sample[:65536]
	}
	for _, b := range sample {
		if b == 0x00 {
			return ""
		}
	}

	text := string(sample)
	// Skip snmp-server location fallback unless nothing else matched
	var fallback string
	for idx, re := range hostnamePatterns {
		m := re.FindStringSubmatch(text)
		if len(m) >= 2 {
			val := strings.TrimSpace(m[1])
			if isValidHostname(val) {
				if idx == 3 {
					fallback = val
					continue
				}
				return val
			}
		}
	}
	return fallback
}

func isValidHostname(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	low := strings.ToLower(s)
	switch low {
	case "localhost", "switch", "default", "none", "null", "unknown", "no", "enable", "config":
		return false
	}
	return true
}
