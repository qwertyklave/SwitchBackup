package webbackup

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestBackupHPE1920SSuccess(t *testing.T) {
	cfg := "!\nhostname LAB-1920S\nvlan 1\n name DEFAULT\nvlan 10\n name MGMT\nvlan 20\n name USERS\nvlan 30\n name VOICE\ninterface 1/1\n description UPLINK-CORE-SWITCH\n switchport mode trunk\n switchport trunk allowed vlan 1,10,20,30\ninterface 1/2\n description WORKSTATION-01\n switchport mode access\n switchport access vlan 20\ninterface 1/3\n description WORKSTATION-02\n switchport mode access\n switchport access vlan 20\ninterface 1/4\n description PHONE-01\n switchport mode access\n switchport access vlan 30\n!\nend\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/htdocs/login/login.lua":
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "1920s-sess", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case "/htdocs/lua/ajax/file_upload_ajax.lua":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"successful": "ready", "url": "/htdocs/pages/base/file_http_download.lsp?filename=startup-config&key=abc123"}`))
		case "/htdocs/pages/base/file_http_download.lsp":
			if r.URL.Query().Get("key") != "abc123" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Disposition", `attachment; filename="startup-config.cfg"`)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(cfg))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := Backup("http", u.Hostname(), port, "admin", "TestPass123!", "hpe-1920s")
	if err != nil {
		t.Fatalf("Backup() failed: %v", err)
	}
	if res.Hostname != "LAB-1920S" {
		t.Fatalf("hostname = %q, want LAB-1920S", res.Hostname)
	}
	if res.Extension != ".cfg" {
		t.Fatalf("ext = %q, want .cfg", res.Extension)
	}
}

func TestBackupRejectsHTMLLoginPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Login</title></head><body><input type="password"></body></html>`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	_, err := Backup("http", u.Hostname(), port, "admin", "wrong", "aruba-instanton-1930")
	if !errors.Is(err, ErrNeedsWebCapture) {
		t.Fatalf("expected ErrNeedsWebCapture, got %v", err)
	}
}

func TestBackupRejectsArubaWCDXMLStatus(t *testing.T) {
	xmlResp := `<?xml version="1.0" encoding="UTF-8" ?><ResponseData><DeviceConfiguration><version>1.0</version></DeviceConfiguration><ActionStatus><requestStatus>401</requestStatus></ActionStatus></ResponseData>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(xmlResp))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	_, err := Backup("http", u.Hostname(), port, "admin", "TestPass123!", "aruba-instanton-1930")
	if !errors.Is(err, ErrNeedsWebCapture) {
		t.Fatalf("expected ErrNeedsWebCapture for WCD XML status, got %v", err)
	}
}

func TestBackupArubaInstantOnRSALoginAndDownload(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey),
	})

	loggedOut := false
	mockCfg := "config-file-header\nSW-LAB-1930-01\nvInstantOn_1930_2.9.0.0\n@\n!\nvlan database\nvlan 10,20,30,40\nexit\nhostname SW-LAB-1930-01\nmanagement vlan 10\ninterface vlan 10\n ip address 192.0.2.10 255.255.255.0\ninterface gigabitethernet1\n description UPLINK-CORE\n switchport mode trunk\n switchport trunk allowed vlan 10,20,30,40\ninterface gigabitethernet2\n description ACCESS-PORT-02\n switchport mode access\n switchport access vlan 20\ninterface gigabitethernet3\n description ACCESS-PORT-03\n switchport mode access\n switchport access vlan 30\n!\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/cs1234abcd/hpe/config/login.htm", http.StatusFound)
		case "/cs1234abcd/hpe/config/login.htm":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><input type="hidden" name="sysName" value="SW-LAB-1930-01"></body></html>`))
		case "/device/wcd":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><ResponseData><DeviceConfiguration><EncryptionSetting><passwEncryptEnable>1</passwEncryptEnable><rsaPublicKey>%s</rsaPublicKey><loginToken>deadbeef</loginToken></EncryptionSetting></DeviceConfiguration></ResponseData>`, string(pubPEM))
		case "/cs1234abcd/hpe/config/system.xml":
			action := r.URL.Query().Get("action")
			if action == "logout" {
				loggedOut = true
				w.WriteHeader(http.StatusOK)
				return
			}
			credHex := r.URL.Query().Get("cred")
			ct, err := hex.DecodeString(credHex)
			if err != nil {
				t.Errorf("invalid cred hex: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, priv, ct)
			if err != nil {
				t.Errorf("RSA decrypt failed: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !strings.Contains(string(plain), "user=admin&password=TestPass123!&ssd=true&token=deadbeef&") {
				t.Errorf("unexpected decrypted payload: %q", string(plain))
				_, _ = w.Write([]byte(`<ResponseData><ActionStatus><statusCode>4</statusCode></ActionStatus></ResponseData>`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sessionID", Value: "ok-sess", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ResponseData><ActionStatus><statusCode>0</statusCode><statusString>OK</statusString></ActionStatus></ResponseData>`))
		case "/cs1234abcd/hpe/http_download":
			c, err := r.Cookie("sessionID")
			if err != nil || c.Value != "ok-sess" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("action") == "2" {
				w.Header().Set("Content-Disposition", "attachment;filename=running-config")
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte(mockCfg))
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := Backup("http", u.Hostname(), port, "admin", "TestPass123!", "aruba-instanton-1930")
	if err != nil {
		t.Fatalf("Backup() failed: %v", err)
	}
	if res.Hostname != "SW-LAB-1930-01" {
		t.Fatalf("hostname = %q, want SW-LAB-1930-01", res.Hostname)
	}
	if res.Extension != ".cfg" {
		t.Fatalf("ext = %q, want .cfg", res.Extension)
	}
	if !loggedOut {
		t.Fatal("expected clean logout call after download")
	}
}
