package webcapture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWebCaptureInterceptsAndSaves(t *testing.T) {
	mockCfg := "! switch running config\nhostname SW-ACCESS-01\nvlan 10\n name USERS\nvlan 20\n name SERVERS\nvlan 30\n name VOICE\ninterface 1/1\n description UPLINK-CORE\n switchport mode trunk\n switchport trunk allowed vlan 10,20,30\ninterface 1/2\n description ACCESS-PORT-02\n switchport mode access\n switchport access vlan 10\ninterface 1/3\n description ACCESS-PORT-03\n switchport mode access\n switchport access vlan 20\ninterface 1/4\n description ACCESS-PORT-04\n switchport mode access\n switchport access vlan 30\n!\nend\n"
	arubaXML := `<?xml version='1.0' encoding='UTF-8'?><ResponseData><ActionStatus><version>1.0</version><requestURL>/cs1234abcd/hpe/config/system.xml</requestURL><statusCode>0</statusCode><deviceStatusCode>0</deviceStatusCode><statusString>OK</statusString></ActionStatus></ResponseData>`
	tinyOctetAsset := strings.Repeat("A", 157)

	mockSwitch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/htdocs/assets/font.woff":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(tinyOctetAsset))
			return
		case "/cs1234abcd/hpe/config/system.xml":
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(arubaXML))
			return
		case "/export":
			w.Header().Set("Content-Disposition", `attachment; filename="startup.cfg"`)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(mockCfg))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "abc", Secure: true, Domain: "127.0.0.1"})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Login OK</body></html>"))
	}))
	defer mockSwitch.Close()

	u, _ := url.Parse(mockSwitch.URL)
	port, _ := strconv.Atoi(u.Port())
	backupDir := t.TempDir()

	capturedCh := make(chan CapturedInfo, 1)
	errCh := make(chan error, 1)

	sess, err := Start("sw-1", "http", u.Hostname(), port, "fallback-sw", backupDir, "admin", "secret",
		func(info CapturedInfo) {
			capturedCh <- info
		},
		func(err error) {
			errCh <- err
		},
	)
	if err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer sess.Stop()

	// Normal page should pass through, strip Secure from Set-Cookie, and inject autofill script
	resp, err := http.Get(sess.LocalURL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Login OK") {
		t.Fatalf("unexpected proxied body: %s", string(body))
	}
	if !strings.Contains(string(body), `var u="admin",p="secret"`) {
		t.Fatalf("expected autofill script in HTML response, got: %s", string(body))
	}
	if sc := resp.Header.Get("Set-Cookie"); strings.Contains(strings.ToLower(sc), "secure") {
		t.Fatalf("Secure attribute should be stripped from Set-Cookie, got %q", sc)
	}

	// Tiny application/octet-stream UI asset (e.g. HPE 1920S 157-byte asset) must NOT be intercepted
	respAsset, err := http.Get(sess.LocalURL + "/htdocs/assets/font.woff")
	if err != nil {
		t.Fatalf("GET font.woff failed: %v", err)
	}
	_, _ = io.ReadAll(respAsset.Body)
	respAsset.Body.Close()
	select {
	case info := <-capturedCh:
		t.Fatalf("Static octet-stream asset must NOT trigger capture, but captured %+v", info)
	default:
	}

	// Aruba Instant On internal system.xml AJAX call must NOT be intercepted
	respXML, err := http.Get(sess.LocalURL + "/cs1234abcd/hpe/config/system.xml")
	if err != nil {
		t.Fatalf("GET system.xml failed: %v", err)
	}
	bodyXML, _ := io.ReadAll(respXML.Body)
	respXML.Body.Close()
	if !strings.Contains(string(bodyXML), "<ActionStatus>") {
		t.Fatalf("expected original Aruba XML to pass through untouched, got: %s", string(bodyXML))
	}
	select {
	case info := <-capturedCh:
		t.Fatalf("Aruba system.xml must NOT trigger capture, but captured %+v", info)
	default:
	}

	// Export endpoint should trigger capture and save with proper filename
	resp2, err := http.Get(sess.LocalURL + "/export")
	if err != nil {
		t.Fatalf("GET /export failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), "Yedek Başarıyla Yakalandı") {
		t.Fatalf("expected confirmation page, got: %s", string(body2))
	}

	select {
	case err := <-errCh:
		t.Fatalf("capture error: %v", err)
	case info := <-capturedCh:
		wantName := fmt.Sprintf("SW-ACCESS-01-%sbackup.cfg", time.Now().Format("02-01-2006"))
		if filepath.Base(info.SavedPath) != wantName {
			t.Fatalf("saved filename = %q, want %q", filepath.Base(info.SavedPath), wantName)
		}
		saved, err := os.ReadFile(info.SavedPath)
		if err != nil {
			t.Fatalf("reading saved file failed: %v", err)
		}
		if string(saved) != mockCfg {
			t.Fatalf("saved content mismatch: got %q", string(saved))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for capture callback")
	}
}
