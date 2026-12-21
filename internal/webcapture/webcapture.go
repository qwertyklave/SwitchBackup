package webcapture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"switchbackup/internal/storage"
	"switchbackup/internal/tlsutil"
	"switchbackup/internal/webbackup"
)

// CapturedInfo describes a backup file intercepted from the switch's web UI.
type CapturedInfo struct {
	SwitchID   string
	SwitchName string
	OrigName   string
	Extension  string
	SavedPath  string
	SizeBytes  int
}

// Session represents an active ephemeral local reverse-proxy capture session.
type Session struct {
	SwitchID     string
	LocalURL     string
	TargetURL    string
	fallbackName string
	backupDir    string
	server       *http.Server
	transport    *http.Transport
	listener     net.Listener
	onCaptured   func(CapturedInfo)
	onError      func(error)
	autofillUser []byte
	autofillPass []byte

	mu     sync.Mutex
	closed bool
	done   bool
}

var backupExts = map[string]bool{
	".cfg":    true,
	".conf":   true,
	".rsc":    true,
	".tar":    true,
	".gz":     true,
	".tgz":    true,
	".zip":    true,
	".backup": true,
	".bak":    true,
	".exp":    true,
}

// staticAssetExts must NEVER be intercepted even if an embedded switch web server
// mistakenly sends them with Content-Type: application/octet-stream (e.g. HPE 1920S).
var staticAssetExts = map[string]bool{
	".js":    true,
	".mjs":   true,
	".css":   true,
	".png":   true,
	".jpg":   true,
	".jpeg":  true,
	".gif":   true,
	".ico":   true,
	".svg":   true,
	".webp":  true,
	".woff":  true,
	".woff2": true,
	".ttf":   true,
	".eot":   true,
	".otf":   true,
	".map":   true,
	".htm":   true,
	".html":  true,
	".xml":   true,
	".json":  true,
	".swf":   true,
	".cur":   true,
}

// Start launches an ephemeral 127.0.0.1 reverse proxy pointing to the target switch.
// All proxy state and optional autofill credentials stay strictly in RAM and are zeroed on Stop.
// As soon as a genuine config download response is intercepted, it saves the file via storage
// and shuts down the proxy automatically.
func Start(switchID, scheme, host string, port int, fallbackName, backupDir, autofillUser, autofillPass string, onCaptured func(CapturedInfo), onError func(error)) (*Session, error) {
	if scheme == "" {
		scheme = "https"
	}
	targetStr := fmt.Sprintf("%s://%s", scheme, host)
	if port > 0 && !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
		targetStr = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	targetURL, err := url.Parse(targetStr)
	if err != nil {
		return nil, fmt.Errorf("geçersiz hedef URL: %w", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("yerel yakalayıcı portu açılamadı: %w", err)
	}

	localAddr := fmt.Sprintf("http://%s", ln.Addr().String())
	sess := &Session{
		SwitchID:     switchID,
		LocalURL:     localAddr,
		TargetURL:    targetStr,
		fallbackName: fallbackName,
		backupDir:    backupDir,
		listener:     ln,
		onCaptured:   onCaptured,
		onError:      onError,
		autofillUser: []byte(autofillUser),
		autofillPass: []byte(autofillPass),
	}

	tr := &http.Transport{
		Proxy:           nil, // Bypass corporate HTTP proxies for direct switch access
		TLSClientConfig: tlsutil.LegacyConfig(),
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = tr
	sess.transport = tr

	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = targetURL.Host
		// Request uncompressed HTML so autofill script can be injected cleanly
		req.Header.Del("Accept-Encoding")
		// Adjust Origin / Referer so switch CSRF checks pass
		if req.Header.Get("Origin") != "" {
			req.Header.Set("Origin", targetURL.Scheme+"://"+targetURL.Host)
		}
		if ref := req.Header.Get("Referer"); ref != "" {
			if refURL, err := url.Parse(ref); err == nil {
				refURL.Scheme = targetURL.Scheme
				refURL.Host = targetURL.Host
				req.Header.Set("Referer", refURL.String())
			}
		}
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		sess.rewriteHeaders(resp, targetURL)

		if sess.shouldIntercept(resp) {
			return sess.handleIntercept(resp)
		}
		if sess.shouldInjectAutofill(resp) {
			return sess.injectAutofill(resp)
		}
		return nil
	}

	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, "Switch bağlantı hatası (%s): %v", targetStr, err)
	}

	srv := &http.Server{
		Handler: proxy,
	}
	sess.server = srv

	go func() {
		_ = srv.Serve(ln)
	}()

	return sess, nil
}

// Stop shuts down the ephemeral proxy server and clears references.
func (s *Session) Stop() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	srv := s.server
	tr := s.transport
	for i := range s.autofillUser {
		s.autofillUser[i] = 0
	}
	for i := range s.autofillPass {
		s.autofillPass[i] = 0
	}
	s.autofillUser = nil
	s.autofillPass = nil
	s.mu.Unlock()

	if tr != nil {
		tr.CloseIdleConnections()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func (s *Session) rewriteHeaders(resp *http.Response, targetURL *url.URL) {
	// Never cache switch pages/cookies on disk in the user's browser
	resp.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate")
	resp.Header.Set("Pragma", "no-cache")

	// Strip Secure / Domain from Set-Cookie so cookies work over http://127.0.0.1
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) > 0 {
		resp.Header.Del("Set-Cookie")
		for _, c := range cookies {
			resp.Header.Add("Set-Cookie", sanitizeCookieHeader(c))
		}
	}

	// Rewrite Location redirects pointing to the switch back through 127.0.0.1
	if loc := resp.Header.Get("Location"); loc != "" {
		if locURL, err := url.Parse(loc); err == nil && locURL.Host != "" {
			if strings.EqualFold(locURL.Hostname(), targetURL.Hostname()) {
				locURL.Scheme = "http"
				locURL.Host = s.listener.Addr().String()
				resp.Header.Set("Location", locURL.String())
			}
		}
	}

	// Remove strict HSTS / CSP / X-Frame-Options restrictions so framesets & localhost autofill work seamlessly
	resp.Header.Del("Strict-Transport-Security")
	resp.Header.Del("Content-Security-Policy")
	resp.Header.Del("Content-Security-Policy-Report-Only")
	resp.Header.Del("X-Frame-Options")
}

func sanitizeCookieHeader(header string) string {
	parts := strings.Split(header, ";")
	var kept []string
	for i, part := range parts {
		p := strings.TrimSpace(part)
		low := strings.ToLower(p)
		if i > 0 && (low == "secure" || strings.HasPrefix(low, "domain=") || strings.HasPrefix(low, "samesite=none")) {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, "; ")
}

func (s *Session) shouldIntercept(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}

	// Explicit Content-Disposition: attachment is the gold standard for real backup downloads
	cd := resp.Header.Get("Content-Disposition")
	if cd != "" {
		disp, _, err := mime.ParseMediaType(cd)
		if err == nil && strings.EqualFold(disp, "attachment") {
			return true
		}
	}

	reqPath := ""
	ext := ""
	if resp.Request != nil && resp.Request.URL != nil {
		reqPath = strings.ToLower(resp.Request.URL.Path)
		ext = strings.ToLower(path.Ext(reqPath))
	}

	// Never intercept static UI assets (fonts, icons, images, JS, CSS, HTML, XML, JSON)
	if staticAssetExts[ext] {
		return false
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "javascript") || strings.Contains(ct, "text/css") || strings.Contains(ct, "image/") || strings.Contains(ct, "font/") {
		return false
	}

	// Genuine backup file extension in URL path
	if backupExts[ext] {
		return true
	}

	// Only intercept generic binary/archive Content-Types when URL path looks like a real backup/download endpoint
	if strings.Contains(ct, "application/octet-stream") ||
		strings.Contains(ct, "application/x-binary") ||
		strings.Contains(ct, "application/x-gzip") ||
		strings.Contains(ct, "application/gzip") ||
		strings.Contains(ct, "application/zip") {
		if strings.Contains(reqPath, "download") ||
			strings.Contains(reqPath, "backup") ||
			strings.Contains(reqPath, "export") ||
			strings.Contains(reqPath, "startup") ||
			strings.Contains(reqPath, "running") ||
			strings.Contains(reqPath, "config") {
			return true
		}
	}

	return false
}

func (s *Session) shouldInjectAutofill(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "text/html") {
		return false
	}
	if ce := strings.ToLower(resp.Header.Get("Content-Encoding")); ce != "" && ce != "identity" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done || s.closed {
		return false
	}
	return len(s.autofillUser) > 0 || len(s.autofillPass) > 0
}

func (s *Session) injectAutofill(resp *http.Response) error {
	s.mu.Lock()
	uBytes := append([]byte(nil), s.autofillUser...)
	pBytes := append([]byte(nil), s.autofillPass...)
	s.mu.Unlock()
	defer func() {
		for i := range uBytes {
			uBytes[i] = 0
		}
		for i := range pBytes {
			pBytes[i] = 0
		}
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}

	uJSON, _ := json.Marshal(string(uBytes))
	pJSON, _ := json.Marshal(string(pBytes))

	script := fmt.Sprintf(`<script>(function(){
var u=%s,p=%s,tries=0;
function isVis(el){return !!(el&&(el.offsetWidth||el.offsetHeight||el.getClientRects().length));}
function setVal(el,val){
  try{
    var d=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,"value");
    if(d&&d.set){d.set.call(el,val);}else{el.value=val;}
    el.dispatchEvent(new Event("input",{bubbles:true}));
    el.dispatchEvent(new Event("change",{bubbles:true}));
    el.dispatchEvent(new KeyboardEvent("keyup",{bubbles:true}));
  }catch(_){}
}
var t=setInterval(function(){
  tries++;
  var pw=null;
  var pws=document.querySelectorAll('input[type="password"]');
  for(var i=0;i<pws.length;i++){if(isVis(pws[i])){pw=pws[i];break;}}
  if(pw){
    var scope=pw.form||document;
    var un=null;
    var cand=scope.querySelectorAll('input[type="text"],input[type="email"],input:not([type])');
    for(var j=0;j<cand.length;j++){if(isVis(cand[j])&&cand[j]!==pw&&!cand[j].readOnly&&!cand[j].disabled){un=cand[j];break;}}
    if(!un&&scope!==document){
      cand=document.querySelectorAll('input[type="text"],input[type="email"],input:not([type])');
      for(var k=0;k<cand.length;k++){if(isVis(cand[k])&&cand[k]!==pw&&!cand[k].readOnly&&!cand[k].disabled){un=cand[k];break;}}
    }
    var filledU=!u,filledP=!p;
    if(un&&u){setVal(un,u);filledU=true;}
    if(pw&&p){setVal(pw,p);filledP=true;}
    if(filledU&&filledP){u="";p="";clearInterval(t);return;}
  }
  if(tries>=50){u="";p="";clearInterval(t);}
},300);
})();</script>`, string(uJSON), string(pJSON))

	// Do NOT inject into <frameset> documents or HTML without </body> (e.g. HPE V1910 index.htm),
	// otherwise Chromium/Edge renders a blank white page.
	low := bytes.ToLower(body)
	idx := bytes.LastIndex(low, []byte("</body>"))
	if bytes.Contains(low, []byte("<frameset")) || idx < 0 {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		resp.Header.Del("Content-Encoding")
		return nil
	}

	out := make([]byte, 0, len(body)+len(script))
	out = append(out, body[:idx]...)
	out = append(out, script...)
	out = append(out, body[idx:]...)

	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Encoding")
	return nil
}

func (s *Session) handleIntercept(resp *http.Response) error {
	s.mu.Lock()
	alreadyDone := s.done
	s.mu.Unlock()
	if alreadyDone {
		return nil
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024*1024))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}

	// Restore response body so browser also completes cleanly if needed
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))

	// Reject tiny payloads (< 400 bytes) or HTML/XML/JSON API envelopes so UI assets are never saved
	if len(data) < 400 || webbackup.IsInvalidBackupPayload(data, resp.Header.Get("Content-Type")) {
		return nil
	}

	rawURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		rawURL = resp.Request.URL.String()
	}
	origName, ext := webbackup.ExtractFilenameAndExt(resp.Header.Get("Content-Disposition"), rawURL, ".cfg")

	switchName := storage.ExtractHostnameFromConfig(data)
	if switchName == "" {
		switchName = s.fallbackName
	}
	if switchName == "" {
		switchName = "SWITCH"
	}

	var savedPath string
	if s.backupDir != "" {
		savedPath, err = storage.SaveBackupToDir(s.backupDir, switchName, ext, data, time.Now())
	} else {
		savedPath, err = storage.SaveBackup(switchName, ext, data, time.Now())
	}
	if err != nil {
		if s.onError != nil {
			s.onError(err)
		}
		return nil
	}

	s.mu.Lock()
	s.done = true
	s.mu.Unlock()

	if s.onCaptured != nil {
		s.onCaptured(CapturedInfo{
			SwitchID:   s.SwitchID,
			SwitchName: switchName,
			OrigName:   origName,
			Extension:  ext,
			SavedPath:  savedPath,
			SizeBytes:  len(data),
		})
	}

	// Replace download payload with a clean confirmation page so the browser doesn't save a duplicate copy
	confirmHTML := fmt.Sprintf(`<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><title>Yedek Yakalandı</title>
<style>body{background:#0f172a;color:#e2e8f0;font-family:system-ui,Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#1e293b;border:1px solid #22c55e;border-radius:12px;padding:32px;max-width:520px;text-align:center}
h2{color:#4ade80;margin:0 0 12px}code{background:#0f172a;padding:4px 8px;border-radius:6px;word-break:break-all;display:inline-block;margin-top:8px;color:#93c5fd}</style></head>
<body><div class="card"><h2>Yedek Başarıyla Yakalandı!</h2><p>Dosya otomatik olarak kaydedildi ve geçici proxy kapatılıyor:</p><code>%s</code><p style="color:#94a3b8;font-size:13px;margin-top:16px">Bu pencereyi kapatabilirsiniz.</p></div></body></html>`,
		html.EscapeString(savedPath))
	resp.Header.Del("Content-Disposition")
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	resp.Body = io.NopCloser(strings.NewReader(confirmHTML))
	resp.ContentLength = int64(len(confirmHTML))
	resp.Header.Set("Content-Length", strconv.Itoa(len(confirmHTML)))

	// Shutdown proxy shortly after returning the confirmation page
	go func() {
		time.Sleep(1500 * time.Millisecond)
		s.Stop()
	}()

	return nil
}
