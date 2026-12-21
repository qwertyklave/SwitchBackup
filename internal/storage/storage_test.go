package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFormatBackupFilename(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 15, 0, 0, time.Local)

	got := FormatBackupFilename("SW-ACCESS-01", ".cfg", now)
	want := "SW-ACCESS-01-21-12-2026backup.cfg"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotNoExt := FormatBackupFilename("SW-ACCESS-01", "", now)
	if gotNoExt != "SW-ACCESS-01-21-12-2026backup" {
		t.Fatalf("got %q, want no-ext format", gotNoExt)
	}

	gotNoDot := FormatBackupFilename("SW:Core/01*", "rsc", now)
	if gotNoDot != "SW-Core-01-21-12-2026backup.rsc" {
		t.Fatalf("unexpected sanitized name: %q", gotNoDot)
	}
}

func TestSaveBackupToDirAndCollision(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 15, 0, 0, time.Local)

	p1, err := SaveBackupToDir(dir, "SW-ACCESS-01", ".cfg", []byte("hostname SW-ACCESS-01\n"), now)
	if err != nil {
		t.Fatalf("SaveBackupToDir 1 failed: %v", err)
	}
	if filepath.Base(p1) != "SW-ACCESS-01-21-12-2026backup.cfg" {
		t.Fatalf("unexpected filename: %s", filepath.Base(p1))
	}

	p2, err := SaveBackupToDir(dir, "SW-ACCESS-01", ".cfg", []byte("hostname SW-ACCESS-01\n"), now)
	if err != nil {
		t.Fatalf("SaveBackupToDir 2 failed: %v", err)
	}
	if filepath.Base(p2) != "SW-ACCESS-01-21-12-2026backup-2.cfg" {
		t.Fatalf("unexpected collision filename: %s", filepath.Base(p2))
	}

	if _, err := os.Stat(p2); err != nil {
		t.Fatalf("saved file missing: %v", err)
	}
}

func TestExtractHostnameFromConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{"HPE/Cisco hostname", "!\nhostname SW-ACCESS-01\n!\n", "SW-ACCESS-01"},
		{"Comware sysname", "#\n sysname CORE-SW-02\n#\n", "CORE-SW-02"},
		{"ProCurve quoted", `hostname "FLOOR1-ARUBA-24"`, "FLOOR1-ARUBA-24"},
		{"MikroTik", "/system identity\nset name=MKT-SW-01\n", "MKT-SW-01"},
		{"SNMP sysname", "snmp-server sysname \"LAB-1920S\"\n", "LAB-1920S"},
		{"XML sysName", "<device><sysName>ARUBA-1930-01</sysName></device>", "ARUBA-1930-01"},
		{"Aruba config-file-header", "config-file-header\nARUBA-MGMT-01\nvInstantOn_1930\n", "ARUBA-MGMT-01"},
		{"Ignore binary", "hostname FAKE\x00binary", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractHostnameFromConfig([]byte(tc.cfg))
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
