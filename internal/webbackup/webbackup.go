package webbackup

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"switchbackup/internal/storage"
	"switchbackup/internal/tlsutil"
)

// ErrNeedsWebCapture is returned when automated HTTP/HTTPS backup cannot download a valid
// config file and the switch should fall back to Katman 3 (interactive web capture proxy).
var ErrNeedsWebCapture = errors.New("otomatik web yedek alınamadı; Web Yakalayıcı kullanılmalı")

// Result contains the downloaded backup file and metadata.
type Result struct {
	Hostname    string
	VendorID    string
	VendorLabel string
	Extension   string
	Data        []byte
	OrigName    string
}

func newClient() (*http.Client, *http.Transport) {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		Proxy:           nil, // Bypass corporate HTTP proxies for direct switch access
		TLSClientConfig: tlsutil.LegacyConfig(),
		DialContext: (&net.Dialer{
			Timeout: 6 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   false,
	}
	return &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   15 * time.Second,
	}, tr
}

func baseURL(scheme, host string, port int) string {
	if scheme == "" {
		scheme = "https"
	}
	if port <= 0 || (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
}

// Backup attempts Katman 1 automated HTTP/HTTPS backup for the detected vendor.
// Never saves HTML login/error pages as backup files.
func Backup(scheme, host string, port int, username, password, vendorID string) (*Result, error) {
	base := baseURL(scheme, host, port)
	client, tr := newClient()
	defer tr.CloseIdleConnections()

	switch vendorID {
	case "hpe-1920s":
		// Use a clean, isolated client/cookie jar for HPE 1920S Lua first so GET / doesn't pollute SID cookies
		if res, err := backupHPE1920S(client, base, host, username, password); err == nil {
			return res, nil
		} else if !errors.Is(err, ErrNeedsWebCapture) {
			return nil, err
		}
		// Fallback to /cs<hex>/hpe/ WCD for newer Instant On / GoAhead firmware on a fresh client
		c2, tr2 := newClient()
		defer tr2.CloseIdleConnections()
		if res, err := backupArubaInstantOn(c2, base, host, username, password, "hpe-1920s"); err == nil {
			return res, nil
		} else if !errors.Is(err, ErrNeedsWebCapture) {
			return nil, err
		}
	case "hpe-1910":
		if res, err := backupHPE1920(client, base, host, username, password, "hpe-1910", "HPE 1910 Series"); err == nil {
			return res, nil
		}
		c2, tr2 := newClient()
		defer tr2.CloseIdleConnections()
		if res, err := backupArubaInstantOn(c2, base, host, username, password, "hpe-1910"); err == nil {
			return res, nil
		}
	case "hpe-1920":
		if res, err := backupHPE1920(client, base, host, username, password, "hpe-1920", "HPE 1920 Series"); err == nil {
			return res, nil
		}
		c2, tr2 := newClient()
		defer tr2.CloseIdleConnections()
		if res, err := backupArubaInstantOn(c2, base, host, username, password, "hpe-1920"); err == nil {
			return res, nil
		}
	case "aruba-instanton-1930", "aruba-instanton":
		return backupArubaInstantOn(client, base, host, username, password, vendorID)
	case "cisco-sg":
		if res, err := backupArubaInstantOn(client, base, host, username, password, "cisco-sg"); err == nil {
			return res, nil
		}
		if res, err := backupCiscoSG(client, base, host, username, password); err == nil {
			return res, nil
		}
	case "tplink":
		if res, err := backupTPLink(client, base, host, username, password); err == nil {
			return res, nil
		}
	case "zyxel":
		if res, err := backupZyxel(client, base, host, username, password); err == nil {
			return res, nil
		}
	default:
		// Try Aruba Instant On / HPE GoAhead-Webs WCD flow first, then 1920S Lua and 1920 Comware
		if res, err := backupArubaInstantOn(client, base, host, username, password, "aruba-instanton"); err == nil {
			return res, nil
		} else if !errors.Is(err, ErrNeedsWebCapture) {
			return nil, err
		}
		if res, err := backupHPE1920S(client, base, host, username, password); err == nil {
			return res, nil
		}
		if res, err := backupHPE1920(client, base, host, username, password, "hpe-1920", "HPE 1920 Series"); err == nil {
			return res, nil
		}
	}

	return nil, ErrNeedsWebCapture
}

var (
	hpe1920SDownloadLSPRe   = regexp.MustCompile(`file_http_download\.lsp\?([^"'\s<>]+)`)
	hpe1920SFullPathRe      = regexp.MustCompile(`"(/htdocs/[^"\s]*download[^"\s]*\?[^"\s]+)"`)
	hpe1920SDownloadQueryRe = regexp.MustCompile(`"[^"]*\?((?:[^"\s]*?(?:file|key|token|config)[^"\s]*))"`)
)

// backupHPE1920S targets HPE OfficeConnect 1920S (FastPath / Broadcom Lua web interface).
// Verified 3-step workflow:
//  0. GET  / (initialize pre-login session/cookie if required by PD.01.xx)
//  1. POST /htdocs/login/login.lua (obtain authenticated session cookie)
//  2. POST /htdocs/lua/ajax/file_upload_ajax.lua?protocol=6 (stage config & get download token)
//  3. GET  /htdocs/pages/base/file_http_download.lsp?<params> (download config)
func backupHPE1920S(client *http.Client, base, host, username, password string) (*Result, error) {
	// Step 0: Warm up landing page (initializes pre-login session cookies on PD.01.05)
	if r0, err := client.Get(base + "/"); err == nil {
		_, _ = io.ReadAll(io.LimitReader(r0.Body, 16384))
		r0.Body.Close()
	}

	loginEndpoints := []string{
		"/htdocs/login/login.lua",
		"/htdocs/lua/ajax/login_ajax.lua",
		"/htdocs/login/login.cgi",
	}

	loggedIn := false
	parsedBase, _ := url.Parse(base)
	for _, ep := range loginEndpoints {
		form := url.Values{
			"username": {username},
			"password": {password},
		}
		resp, err := client.PostForm(base+ep, form)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusFound {
			low := strings.ToLower(string(body))
			if strings.Contains(low, "invalid username") || strings.Contains(low, "login failed") || strings.Contains(low, "authentication failed") {
				return nil, errors.New("Web girişi başarısız: kullanıcı adı veya şifre hatalı")
			}
			if strings.Contains(low, "maximum number of") || strings.Contains(low, "already logged in") {
				return nil, errors.New("Switch'te başka bir web oturumu açık (önce tarayıcıdan Log Out yapın)")
			}
			hasCookie := len(resp.Cookies()) > 0
			if !hasCookie && parsedBase != nil && client.Jar != nil {
				hasCookie = len(client.Jar.Cookies(parsedBase)) > 0
			}
			if hasCookie || resp.StatusCode == http.StatusOK {
				loggedIn = true
				break
			}
		}
	}

	if !loggedIn {
		return nil, fmt.Errorf("%w (1920S giriş oturumu açılamadı)", ErrNeedsWebCapture)
	}

	// Best-effort clean logout on exit so 1920S session slots are freed immediately
	defer func() {
		for _, lep := range []string{
			"/htdocs/login/login.lua?logout=1",
			"/htdocs/pages/main/logout.lsp",
			"/htdocs/lua/ajax/logout_ajax.lua",
		} {
			if lr, err := client.Get(base + lep); err == nil {
				_, _ = io.ReadAll(io.LimitReader(lr.Body, 2048))
				lr.Body.Close()
				if lr.StatusCode == http.StatusOK || lr.StatusCode == http.StatusFound {
					break
				}
			}
		}
	}()

	referer := base + "/htdocs/pages/base/file_upload_modal.lsp?help=/htdocs/lang/en_us/help/base/help_file_transfer.lsp&filetypes=6&protocol=6"
	ajaxURL := base + "/htdocs/lua/ajax/file_upload_ajax.lua?protocol=6"

	// Step 2: Request config staging via AJAX (retry briefly if switch reports busy/in_progress)
	var downloadURLs []string
	var lastStageStatus string
	for attempt := 0; attempt < 3; attempt++ {
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		urls, stageInfo := stageHPE1920SConfig(client, base, ajaxURL, referer, ts)
		lastStageStatus = stageInfo
		if len(urls) > 0 {
			downloadURLs = urls
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Fallback static endpoints for older/alternate 1920S firmware builds
	downloadURLs = append(downloadURLs,
		base+"/htdocs/pages/base/http_file_download.lsp?type=startup-config",
		base+"/htdocs/pages/base/file_download.lua?type=startup-config",
		base+"/htdocs/pages/base/file_download.lua?type=running-config",
		base+"/htdocs/lua/ajax/file_download_ajax.lua?file=startup-config",
	)

	for _, dlURL := range downloadURLs {
		res, err := tryDownloadWithHeaders(client, dlURL, referer, host, "", "hpe-1920s", "HPE OfficeConnect 1920S", ".cfg", false, "", "")
		if err == nil {
			return res, nil
		}
	}
	if lastStageStatus != "" {
		return nil, fmt.Errorf("%w (1920S stage: %s)", ErrNeedsWebCapture, lastStageStatus)
	}
	return nil, ErrNeedsWebCapture
}

func stageHPE1920SConfig(client *http.Client, base, ajaxURL, referer, ts string) ([]string, string) {
	var urls []string
	var lastSummary string
	parseStageResp := func(statusCode int, body string) {
		unescaped := strings.ReplaceAll(body, `\/`, `/`)
		if m := hpe1920SDownloadLSPRe.FindStringSubmatch(unescaped); len(m) >= 2 {
			urls = append(urls, base+"/htdocs/pages/base/file_http_download.lsp?"+m[1])
		}
		if m := hpe1920SFullPathRe.FindStringSubmatch(unescaped); len(m) >= 2 {
			urls = append(urls, base+m[1])
		}
		if len(urls) == 0 {
			if m := hpe1920SDownloadQueryRe.FindStringSubmatch(unescaped); len(m) >= 2 {
				urls = append(urls, base+"/htdocs/pages/base/file_http_download.lsp?"+m[1])
			}
		}
		if len(urls) == 0 {
			snippet := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(body, "\r", ""), "\n", " "))
			if len(snippet) > 90 {
				snippet = snippet[:90]
			}
			lastSummary = fmt.Sprintf("HTTP %d: %s", statusCode, snippet)
		}
	}

	// Attempt 2A: application/x-www-form-urlencoded (PD.01/PD.02 standard)
	formBody := "file_type_sel[]=config&http_token=" + ts
	if req, err := http.NewRequest(http.MethodPost, ajaxURL, strings.NewReader(formBody)); err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Referer", referer)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if resp, err := client.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			resp.Body.Close()
			parseStageResp(resp.StatusCode, string(b))
		}
	}
	if len(urls) > 0 {
		return urls, ""
	}

	// Attempt 2B: multipart/form-data (newer PD.02 firmware builds)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("file_type_sel[]", "config")
	_ = mw.WriteField("http_token", ts)
	_ = mw.Close()
	if req, err := http.NewRequest(http.MethodPost, ajaxURL, &mpBuf); err == nil {
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Referer", referer)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if resp, err := client.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			resp.Body.Close()
			parseStageResp(resp.StatusCode, string(b))
		}
	}
	return urls, lastSummary
}

// backupHPE1920 targets HPE 1910 / 1920 (Comware 5 web UI).
func backupHPE1920(client *http.Client, base, host, username, password, vendorID, vendorLabel string) (*Result, error) {
	loginEndpoints := []string{
		"/wcn/login",
		"/wcn/cgi-bin/login",
		"/wnm/login",
		"/login.cgi",
	}
	for _, ep := range loginEndpoints {
		form := url.Values{
			"user_name": {username},
			"password":  {password},
			"username":  {username},
		}
		resp, err := client.PostForm(base+ep, form)
		if err != nil {
			continue
		}
		_, _ = io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
	}

	downloadEndpoints := []string{
		"/wcn/config/startup.cfg",
		"/wcn/system/config/export",
		"/wcn/file/download?file=startup.cfg",
		"/wnm/config/startup.cfg",
		"/wnm/system/config/backup",
		"/system/config/startup.cfg",
	}
	for _, ep := range downloadEndpoints {
		res, err := tryDownload(client, base+ep, host, username, password, vendorID, vendorLabel, ".cfg")
		if err == nil {
			return res, nil
		}
	}
	return nil, ErrNeedsWebCapture
}

var (
	arubaSysNameRe      = regexp.MustCompile(`(?i)name=["']sysName["'][^>]*value=["']([^"']+)["']`)
	arubaEncryptEnRe    = regexp.MustCompile(`(?is)<passwEncryptEnable>\s*([^<\s]+)\s*</passwEncryptEnable>`)
	arubaRSAPubKeyRe    = regexp.MustCompile(`(?is)<rsaPublicKey>(.*?)</rsaPublicKey>`)
	arubaLoginTokenRe   = regexp.MustCompile(`(?is)<loginToken>\s*([^<\s]*)\s*</loginToken>`)
	arubaStatusCodeRe   = regexp.MustCompile(`(?is)<statusCode>\s*([^<\s]+)\s*</statusCode>`)
	arubaCSPrefixPathRe = regexp.MustCompile(`^(/cs[0-9a-fA-F]+/hpe|/hpe)/`)
)

// jsEncodeURIComponent mirrors JavaScript's encodeURIComponent() used in Aruba Instant On login.htm.
// Unreserved characters: A-Z a-z 0-9 - _ . ! ~ * ' ( )
func jsEncodeURIComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encryptArubaCreds(pemStr, username, password, loginToken string) (string, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return "", errors.New("RSA public key çözümlenemedi")
	}

	var pub *rsa.PublicKey
	if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		pub = k
	} else if anyKey, err2 := x509.ParsePKIXPublicKey(block.Bytes); err2 == nil {
		if rk, ok := anyKey.(*rsa.PublicKey); ok {
			pub = rk
		}
	}
	if pub == nil {
		return "", errors.New("desteklenmeyen RSA public key formatı")
	}

	payload := fmt.Sprintf("user=%s&password=%s&ssd=true&token=%s&",
		jsEncodeURIComponent(strings.TrimSpace(username)),
		jsEncodeURIComponent(password),
		loginToken,
	)
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(payload))
	if err != nil {
		return "", fmt.Errorf("RSA şifreleme hatası: %w", err)
	}
	return hex.EncodeToString(ct), nil
}

// backupArubaInstantOn targets Aruba Instant On 1930 / 1830 / 1960 (and compatible HPE GoAhead-Webs
// /cs<hex>/hpe/ switches) with 100% automated RSA + WCD login and http_download config export.
func backupArubaInstantOn(client *http.Client, base, host, username, password, vendorID string) (*Result, error) {
	label := "Aruba Instant On"
	switch vendorID {
	case "aruba-instanton-1930":
		label = "Aruba Instant On 1930"
	case "hpe-1920s":
		label = "HPE OfficeConnect 1920S"
	case "hpe-1910":
		label = "HPE 1910 Series"
	case "hpe-1920":
		label = "HPE 1920 Series"
	}

	// Step 1: GET / to discover dynamic /cs<hex>/hpe prefix and optional sysName
	landingResp, err := client.Get(base + "/")
	if err != nil {
		return nil, ErrNeedsWebCapture
	}
	landingBody, _ := io.ReadAll(io.LimitReader(landingResp.Body, 65536))
	landingResp.Body.Close()

	hpeBase := ""
	if landingResp.Request != nil && landingResp.Request.URL != nil {
		if m := arubaCSPrefixPathRe.FindStringSubmatch(landingResp.Request.URL.Path); len(m) >= 2 {
			hpeBase = m[1]
		}
	}
	if hpeBase == "" {
		// Not an Aruba Instant On / HPE /cs<hex>/hpe/ interface
		return nil, ErrNeedsWebCapture
	}

	loginSysName := ""
	if m := arubaSysNameRe.FindSubmatch(landingBody); len(m) >= 2 {
		loginSysName = strings.TrimSpace(string(m[1]))
	}

	// Step 2: Fetch WCD EncryptionSetting (RSA public key + loginToken)
	encResp, err := client.Get(base + "/device/wcd?{EncryptionSetting}")
	if err != nil {
		return nil, ErrNeedsWebCapture
	}
	encBody, _ := io.ReadAll(io.LimitReader(encResp.Body, 32768))
	encResp.Body.Close()
	encXML := string(encBody)

	passwEnc := "0"
	if m := arubaEncryptEnRe.FindStringSubmatch(encXML); len(m) >= 2 {
		passwEnc = strings.TrimSpace(m[1])
	}

	// Step 3: Build login URL (RSA-encrypted cred or plaintext fallback)
	var loginURL string
	if passwEnc == "1" {
		keyMatch := arubaRSAPubKeyRe.FindStringSubmatch(encXML)
		if len(keyMatch) < 2 {
			return nil, ErrNeedsWebCapture
		}
		loginToken := ""
		if tm := arubaLoginTokenRe.FindStringSubmatch(encXML); len(tm) >= 2 {
			loginToken = strings.TrimSpace(tm[1])
		}
		credHex, err := encryptArubaCreds(keyMatch[1], username, password, loginToken)
		if err != nil {
			return nil, ErrNeedsWebCapture
		}
		loginURL = fmt.Sprintf("%s%s/config/system.xml?action=login&cred=%s", base, hpeBase, credHex)
	} else {
		loginURL = fmt.Sprintf("%s%s/config/system.xml?action=login&user=%s&password=%s&ssd=true&",
			base, hpeBase, jsEncodeURIComponent(strings.TrimSpace(username)), jsEncodeURIComponent(password))
	}

	loginResp, err := client.Get(loginURL)
	if err != nil {
		return nil, ErrNeedsWebCapture
	}
	loginBody, _ := io.ReadAll(io.LimitReader(loginResp.Body, 16384))
	loginResp.Body.Close()

	statusCode := ""
	if m := arubaStatusCodeRe.FindStringSubmatch(string(loginBody)); len(m) >= 2 {
		statusCode = strings.TrimSpace(m[1])
	}

	switch statusCode {
	case "0", "9", "10", "12", "13", "14":
		// Authenticated! Ensure clean logout after download so web sessions are never exhausted.
		defer func() {
			if lr, err := client.Get(fmt.Sprintf("%s%s/config/system.xml?action=logout", base, hpeBase)); err == nil {
				_, _ = io.ReadAll(io.LimitReader(lr.Body, 4096))
				lr.Body.Close()
			}
		}()
	case "4":
		return nil, errors.New("Web girişi başarısız: kullanıcı adı veya şifre hatalı")
	case "5":
		return nil, errors.New("Switch'te çok fazla açık web oturumu var, biraz bekleyip tekrar deneyin")
	default:
		return nil, ErrNeedsWebCapture
	}

	// Step 4: Download running-config (action=2), fallback to startup-config (action=3)
	downloadEndpoints := []string{
		fmt.Sprintf("%s%s/http_download?action=2&ssd=4", base, hpeBase),
		fmt.Sprintf("%s%s/http_download?action=3&ssd=4", base, hpeBase),
	}

	for _, ep := range downloadEndpoints {
		res, err := tryDownloadSession(client, ep, host, loginSysName, vendorID, label, ".cfg", false, "", "")
		if err == nil {
			return res, nil
		}
	}
	return nil, ErrNeedsWebCapture
}

func backupCiscoSG(client *http.Client, base, host, username, password string) (*Result, error) {
	endpoints := []string{
		"/config/running-config.txt",
		"/config/startup-config.txt",
		"/System/file_download.htm?type=startup",
	}
	for _, ep := range endpoints {
		res, err := tryDownload(client, base+ep, host, username, password, "cisco-sg", "Cisco CBS/SG", ".cfg")
		if err == nil {
			return res, nil
		}
	}
	return nil, ErrNeedsWebCapture
}

func backupTPLink(client *http.Client, base, host, username, password string) (*Result, error) {
	form := url.Values{
		"username": {username},
		"password": {password},
	}
	if resp, err := client.PostForm(base+"/logon.cgi", form); err == nil {
		_, _ = io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
	}
	endpoints := []string{
		"/config_back.cgi?btnBackup=Backup+Config",
		"/data/sys_backup_cfg.bin",
		"/userRpm/ConfigBackupRpm.htm",
	}
	for _, ep := range endpoints {
		res, err := tryDownload(client, base+ep, host, username, password, "tplink", "TP-Link", ".cfg")
		if err == nil {
			return res, nil
		}
	}
	return nil, ErrNeedsWebCapture
}

func backupZyxel(client *http.Client, base, host, username, password string) (*Result, error) {
	endpoints := []string{
		"/cgi-bin/export_config.cgi",
		"/config/backup.cfg",
	}
	for _, ep := range endpoints {
		res, err := tryDownload(client, base+ep, host, username, password, "zyxel", "Zyxel", ".cfg")
		if err == nil {
			return res, nil
		}
	}
	return nil, ErrNeedsWebCapture
}

func tryDownload(client *http.Client, targetURL, host, username, password, vendorID, vendorLabel, fallbackExt string) (*Result, error) {
	return tryDownloadWithHeaders(client, targetURL, "", host, "", vendorID, vendorLabel, fallbackExt, true, username, password)
}

func tryDownloadSession(client *http.Client, targetURL, host, fallbackSysName, vendorID, vendorLabel, fallbackExt string, useBasicAuth bool, username, password string) (*Result, error) {
	return tryDownloadWithHeaders(client, targetURL, "", host, fallbackSysName, vendorID, vendorLabel, fallbackExt, useBasicAuth, username, password)
}

func tryDownloadWithHeaders(client *http.Client, targetURL, referer, host, fallbackSysName, vendorID, vendorLabel, fallbackExt string, useBasicAuth bool, username, password string) (*Result, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	if useBasicAuth && username != "" {
		req.SetBasicAuth(username, password)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, ErrNeedsWebCapture
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 20*1024*1024))
	if err != nil || len(data) < 400 {
		return nil, ErrNeedsWebCapture
	}

	if IsInvalidBackupPayload(data, resp.Header.Get("Content-Type")) {
		return nil, ErrNeedsWebCapture
	}

	origName, ext := ExtractFilenameAndExt(resp.Header.Get("Content-Disposition"), targetURL, fallbackExt)
	hostname := storage.ExtractHostnameFromConfig(data)
	if hostname == "" && fallbackSysName != "" {
		hostname = fallbackSysName
	}
	if hostname == "" {
		hostname = host
	}

	return &Result{
		Hostname:    hostname,
		VendorID:    vendorID,
		VendorLabel: vendorLabel,
		Extension:   ext,
		Data:        data,
		OrigName:    origName,
	}, nil
}

// LooksLikeHTML returns true if the response looks like an HTML login or error page
// rather than a genuine switch configuration backup.
func LooksLikeHTML(data []byte, contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return true
	}
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	low := strings.ToLower(string(bytes.TrimSpace(sample)))
	if strings.HasPrefix(low, "<!doctype html") ||
		strings.HasPrefix(low, "<html") ||
		strings.Contains(low, "<head>") ||
		strings.Contains(low, "<body") ||
		strings.Contains(low, "type=\"password\"") {
		return true
	}
	return false
}

// IsInvalidBackupPayload rejects HTML login/error pages as well as small XML/JSON
// API status or authentication error envelopes (e.g., Aruba Instant On WCD <ResponseData><ActionStatus>).
func IsInvalidBackupPayload(data []byte, contentType string) bool {
	if LooksLikeHTML(data, contentType) {
		return true
	}

	sample := data
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	low := strings.ToLower(string(bytes.TrimSpace(sample)))

	if strings.HasPrefix(low, "<?xml") || strings.HasPrefix(low, "<responsedata") || strings.HasPrefix(low, "<error") {
		xmlErrorMarkers := []string{
			"<actionstatus>",
			"<statuscode>",
			"<errorcode>",
			"<errormessage>",
			"unauthorized",
			"not authorized",
			"authentication",
			"session expired",
			"login required",
		}
		for _, marker := range xmlErrorMarkers {
			if strings.Contains(low, marker) {
				return true
			}
		}
		if strings.Contains(low, "<responsedata>") && len(data) < 2048 {
			return true
		}
	}

	if strings.HasPrefix(low, "{") && len(data) < 2048 {
		jsonErrorMarkers := []string{`"error"`, `"unauthorized"`, `"status"`, `"login"`, `"successful"`, `"result"`}
		for _, marker := range jsonErrorMarkers {
			if strings.Contains(low, marker) {
				return true
			}
		}
	}

	// Reject JavaScript redirect stubs or short plain-text error pages (e.g. legacy HPE V1910/1920 1KB stubs)
	badWebMarkers := []string{
		"<script",
		"window.location",
		"top.location",
		"document.location",
		"session expired",
		"session timeout",
		"please login",
		"access denied",
		"file not found",
		"404 not found",
	}
	for _, marker := range badWebMarkers {
		if strings.Contains(low, marker) {
			return true
		}
	}

	// If payload is plain text (no NUL bytes) and < 1500 bytes, require at least one real switch config keyword
	isBinary := bytes.IndexByte(sample, 0x00) >= 0
	if !isBinary && len(data) < 1500 {
		configKeywords := []string{
			"interface ", "vlan ", "sysname ", "hostname ", "ip address",
			"ip route", "snmp", "user-interface", "config-file-header",
			"spanning-tree", "stp ", "local-user", "version ",
		}
		hasKeyword := false
		for _, kw := range configKeywords {
			if strings.Contains(low, kw) {
				hasKeyword = true
				break
			}
		}
		if !hasKeyword {
			return true
		}
	}

	return false
}

// ExtractFilenameAndExt derives the backup filename and original extension from
// Content-Disposition or URL path.
func ExtractFilenameAndExt(contentDisposition, rawURL, fallbackExt string) (string, string) {
	if contentDisposition != "" {
		if _, params, err := mime.ParseMediaType(contentDisposition); err == nil {
			if fn := strings.TrimSpace(params["filename"]); fn != "" {
				ext := path.Ext(fn)
				if ext != "" {
					return fn, storage.NormalizeExt(ext)
				}
				return fn, storage.NormalizeExt(fallbackExt)
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		base := path.Base(u.Path)
		if base != "" && base != "/" && base != "." {
			if ext := path.Ext(base); ext != "" && !isWebScriptExt(ext) {
				return base, storage.NormalizeExt(ext)
			}
		}
	}
	return "", storage.NormalizeExt(fallbackExt)
}

func isWebScriptExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".lua", ".lsp", ".cgi", ".htm", ".html", ".php", ".asp", ".aspx", ".jsp", ".js", ".css", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2":
		return true
	}
	return false
}
