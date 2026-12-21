package detector

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"switchbackup/internal/tlsutil"
)

// Protocol represents a discovered management protocol.
type Protocol string

const (
	ProtoSSH    Protocol = "ssh"
	ProtoHTTPS  Protocol = "https"
	ProtoHTTP   Protocol = "http"
	ProtoTelnet Protocol = "telnet"
)

// Result holds automatic discovery output for a switch.
type Result struct {
	Host        string
	SSHOpen     bool
	SSHPort     int
	SSHBanner   string
	HTTPSOpen   bool
	HTTPSPort   int
	HTTPOpen    bool
	HTTPPort    int
	TelnetOpen  bool
	TelnetPort  int
	WebScheme   string // "https" or "http"
	WebPort     int
	WebServer   string
	WebTitle    string
	WebURL      string
	CertCN      string
	VendorID    string
	VendorLabel string
	Preferred   Protocol
	Notes       string
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

// ParseHostPort splits an input such as "192.168.1.10" or "192.168.1.10:8443".
func ParseHostPort(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "ssh://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if pn, err := strconv.Atoi(p); err == nil && pn > 0 && pn <= 65535 {
			return h, pn
		}
		return h, 0
	}
	return s, 0
}

// Detect probes management ports sequentially to minimize IPS/firewall port-scan alerts.
// Standard order: SSH (22) -> HTTPS (443) -> HTTP (80) -> Telnet (23).
// If customPort is specified, only that single port is probed.
func Detect(rawTarget string) Result {
	host, customPort := ParseHostPort(rawTarget)
	res := Result{
		Host: host,
	}

	var sshBanner string
	var webInfo webProbeInfo

	if customPort > 0 {
		switch customPort {
		case 22, 2222:
			if open, banner := probeSSH(host, customPort); open {
				res.SSHOpen = true
				res.SSHPort = customPort
				sshBanner = banner
			}
		case 23, 2323:
			if probeTCP(host, customPort, 2*time.Second) {
				res.TelnetOpen = true
				res.TelnetPort = customPort
			}
		default:
			if info := probeWeb(host, customPort, "https"); info.open {
				res.HTTPSOpen = true
				res.HTTPSPort = customPort
				webInfo = info
				res.WebScheme = "https"
				res.WebPort = customPort
			} else if info := probeWeb(host, customPort, "http"); info.open {
				res.HTTPOpen = true
				res.HTTPPort = customPort
				webInfo = info
				res.WebScheme = "http"
				res.WebPort = customPort
			}
		}
	} else {
		// Step 1: SSH (22) — if open, do NOT probe 443/80/23 unnecessarily
		if open, banner := probeSSH(host, 22); open {
			res.SSHOpen = true
			res.SSHPort = 22
			sshBanner = banner
		} else {
			// Step 2: HTTPS (443)
			if info := probeWeb(host, 443, "https"); info.open {
				res.HTTPSOpen = true
				res.HTTPSPort = 443
				webInfo = info
				res.WebScheme = "https"
				res.WebPort = 443
			} else if info := probeWeb(host, 80, "http"); info.open {
				// Step 3: HTTP (80)
				res.HTTPOpen = true
				res.HTTPPort = 80
				webInfo = info
				res.WebScheme = "http"
				res.WebPort = 80
			} else if probeTCP(host, 23, 2*time.Second) {
				// Step 4: Telnet (23) only if SSH/HTTPS/HTTP are all closed
				res.TelnetOpen = true
				res.TelnetPort = 23
			}
		}
	}

	res.SSHBanner = sshBanner

	if webInfo.open {
		res.WebServer = webInfo.server
		res.WebTitle = webInfo.title
		res.WebURL = webInfo.finalURL
		res.CertCN = webInfo.certCN
		// If HTTP redirected to HTTPS and HTTPS wasn't already picked, record it
		if res.WebScheme == "http" && strings.HasPrefix(webInfo.finalURL, "https://") {
			res.WebScheme = "https"
			if res.WebPort == 80 {
				res.WebPort = 443
			}
		}
	}

	// Classify vendor/model using both SSH banner and web fingerprints
	vendorID, vendorLabel := classify(sshBanner, webInfo, res)
	res.VendorID = vendorID
	res.VendorLabel = vendorLabel

	switch {
	case res.SSHOpen:
		res.Preferred = ProtoSSH
	case res.HTTPSOpen:
		res.Preferred = ProtoHTTPS
	case res.HTTPOpen:
		res.Preferred = ProtoHTTP
	case res.TelnetOpen:
		res.Preferred = ProtoTelnet
	default:
		res.Notes = "Hiçbir yönetim portu (22/443/80/23) açık değil"
	}

	return res
}

// DetectWeb lazily probes HTTPS (443) then HTTP (80) — used only when SSH was open
// during initial detection yet SSH backup failed.
func DetectWeb(rawTarget string) Result {
	host, customPort := ParseHostPort(rawTarget)
	res := Result{Host: host}

	httpsPort, httpPort := 443, 80
	if customPort > 0 && customPort != 22 && customPort != 2222 && customPort != 23 && customPort != 2323 {
		httpsPort, httpPort = customPort, customPort
	}

	var webInfo webProbeInfo
	if info := probeWeb(host, httpsPort, "https"); info.open {
		res.HTTPSOpen = true
		res.HTTPSPort = httpsPort
		webInfo = info
		res.WebScheme = "https"
		res.WebPort = httpsPort
		res.Preferred = ProtoHTTPS
	} else if info := probeWeb(host, httpPort, "http"); info.open {
		res.HTTPOpen = true
		res.HTTPPort = httpPort
		webInfo = info
		res.WebScheme = "http"
		res.WebPort = httpPort
		res.Preferred = ProtoHTTP
	}

	if webInfo.open {
		res.WebServer = webInfo.server
		res.WebTitle = webInfo.title
		res.WebURL = webInfo.finalURL
		res.CertCN = webInfo.certCN
		if res.WebScheme == "http" && strings.HasPrefix(webInfo.finalURL, "https://") {
			res.WebScheme = "https"
			if res.WebPort == 80 {
				res.WebPort = 443
			}
		}
		res.VendorID, res.VendorLabel = classify("", webInfo, res)
	}
	return res
}

type webProbeInfo struct {
	open     bool
	server   string
	title    string
	body     string
	finalURL string
	certCN   string
	headers  http.Header
	status   int
}

func probeTCP(host string, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeSSH(host string, port int) (bool, string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 2500*time.Millisecond)
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))

	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		// Port is open even if banner read timed out
		return true, ""
	}
	return true, strings.TrimSpace(line)
}

func probeWeb(host string, port int, scheme string) webProbeInfo {
	info := webProbeInfo{}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// Quick TCP dial first so closed ports fail cleanly
	if !probeTCP(host, port, 2500*time.Millisecond) {
		return info
	}

	tr := &http.Transport{
		Proxy:             nil, // Never route LAN switch probes through a corporate HTTP proxy
		TLSClientConfig:   tlsutil.LegacyConfig(),
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: 2500 * time.Millisecond,
		}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   4 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	targetURL := fmt.Sprintf("%s://%s/", scheme, addr)
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		targetURL = fmt.Sprintf("%s://%s/", scheme, host)
	}

	resp, err := client.Get(targetURL)
	if err != nil {
		// If TLS handshake or HTTP request fails (e.g. legacy SSL-only port 443), mark closed
		// so Detect / DetectWeb automatically falls back to HTTP (port 80).
		return info
	}
	defer resp.Body.Close()
	info.open = true

	info.status = resp.StatusCode
	info.server = resp.Header.Get("Server")
	info.headers = resp.Header.Clone()
	if resp.Request != nil && resp.Request.URL != nil {
		info.finalURL = resp.Request.URL.String()
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		info.certCN = strings.TrimSpace(cert.Subject.CommonName + " " + cert.Issuer.CommonName)
	}

	limited := io.LimitReader(resp.Body, 32768)
	bodyBytes, _ := io.ReadAll(limited)
	info.body = string(bodyBytes)

	if m := titleRe.FindStringSubmatch(info.body); len(m) >= 2 {
		info.title = strings.TrimSpace(htmlUnescapeSimple(m[1]))
	}
	return info
}

func htmlUnescapeSimple(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ")
	return strings.TrimSpace(r.Replace(s))
}

func classify(sshBanner string, web webProbeInfo, res Result) (string, string) {
	b := strings.ToLower(sshBanner)
	combinedWeb := strings.ToLower(strings.Join([]string{
		web.title, web.server, web.finalURL, web.certCN, web.body,
	}, " "))

	// 1. Check specific HPE / Aruba web-only switches first (highest user priority)
	if strings.Contains(combinedWeb, "1930") && (strings.Contains(combinedWeb, "instant on") || strings.Contains(combinedWeb, "aruba") || strings.Contains(combinedWeb, "hpe")) {
		return "aruba-instanton-1930", "Aruba Instant On 1930"
	}
	if strings.Contains(combinedWeb, "1830") && (strings.Contains(combinedWeb, "instant on") || strings.Contains(combinedWeb, "aruba")) {
		return "aruba-instanton", "Aruba Instant On 1830"
	}
	if strings.Contains(combinedWeb, "1960") && (strings.Contains(combinedWeb, "instant on") || strings.Contains(combinedWeb, "aruba")) {
		return "aruba-instanton", "Aruba Instant On 1960"
	}
	if strings.Contains(combinedWeb, "instant on") || strings.Contains(combinedWeb, "instanton") {
		return "aruba-instanton", "Aruba Instant On"
	}
	if strings.Contains(combinedWeb, "1920s") || strings.Contains(combinedWeb, "jl380") || strings.Contains(combinedWeb, "jl381") || strings.Contains(combinedWeb, "jl382") || strings.Contains(combinedWeb, "jl383") || strings.Contains(combinedWeb, "jl384") || strings.Contains(combinedWeb, "jl385") || strings.Contains(combinedWeb, "jl386") || strings.Contains(combinedWeb, "login.lua") {
		return "hpe-1920s", "HPE OfficeConnect 1920S"
	}
	if strings.Contains(combinedWeb, "v1910") || strings.Contains(combinedWeb, "1910-") || strings.Contains(combinedWeb, "je005") || strings.Contains(combinedWeb, "je006") || strings.Contains(combinedWeb, "je007") || strings.Contains(combinedWeb, "je008") || strings.Contains(combinedWeb, "je009") || strings.Contains(combinedWeb, "jg348") || strings.Contains(combinedWeb, "jg349") || strings.Contains(combinedWeb, "jg350") || strings.Contains(combinedWeb, "jg536") || strings.Contains(combinedWeb, "jg537") || strings.Contains(combinedWeb, "jg538") || strings.Contains(combinedWeb, "jg539") || strings.Contains(combinedWeb, "jg540") || (strings.Contains(combinedWeb, "1910") && (strings.Contains(combinedWeb, "hp ") || strings.Contains(combinedWeb, "hpe") || strings.Contains(combinedWeb, "3com"))) || strings.Contains(combinedWeb, "web network management") {
		return "hpe-1910", "HPE 1910 Series"
	}
	if (strings.Contains(combinedWeb, "1920") && (strings.Contains(combinedWeb, "hp ") || strings.Contains(combinedWeb, "hpe") || strings.Contains(combinedWeb, "jg92"))) || strings.Contains(combinedWeb, "/wcn/") || strings.Contains(combinedWeb, "/wnm/") {
		return "hpe-1920", "HPE 1920 Series"
	}

	// 2. Check SSH banners
	if b != "" {
		switch {
		case strings.Contains(b, "comware"):
			return "hpe-comware", "HPE Comware"
		case strings.Contains(b, "arubaos-cx") || strings.Contains(b, "aoscx"):
			return "aruba-cx", "Aruba CX"
		case strings.Contains(b, "mocana") || strings.Contains(b, "procurve") || strings.Contains(b, "aruba"):
			return "hpe-procurve", "HPE/Aruba ProCurve"
		case strings.Contains(b, "cisco"):
			return "cisco-ios", "Cisco IOS/NX-OS"
		case strings.Contains(b, "rosssh") || strings.Contains(b, "mikrotik"):
			return "mikrotik", "MikroTik RouterOS"
		case strings.Contains(b, "huawei") || strings.Contains(b, "vrp"):
			return "huawei-vrp", "Huawei VRP"
		case strings.Contains(b, "junos") || strings.Contains(b, "juniper"):
			return "juniper", "Juniper Junos"
		case strings.Contains(b, "ruijie") || strings.Contains(b, "rgos"):
			return "ruijie", "Ruijie"
		case strings.Contains(b, "zyxel"):
			return "zyxel", "Zyxel"
		case strings.Contains(b, "tp-link") || strings.Contains(b, "tplink"):
			return "tplink", "TP-Link"
		case strings.Contains(b, "d-link") || strings.Contains(b, "dlink"):
			return "dlink", "D-Link"
		}
	}

	// 3. Check broader web fingerprints
	if web.open {
		switch {
		case strings.Contains(combinedWeb, "aruba") && strings.Contains(combinedWeb, "cx"):
			return "aruba-cx", "Aruba CX"
		case strings.Contains(combinedWeb, "aruba"):
			return "aruba-instanton", "Aruba Switch"
		case strings.Contains(combinedWeb, "hp ") || strings.Contains(combinedWeb, "hewlett-packard") || strings.Contains(combinedWeb, "hpe ") || strings.Contains(combinedWeb, "procurve"):
			return "hpe-procurve", "HPE Switch"
		case strings.Contains(combinedWeb, "comware") || strings.Contains(combinedWeb, "h3c"):
			return "hpe-comware", "HPE Comware"
		case strings.Contains(combinedWeb, "cbs") || strings.Contains(combinedWeb, "sg200") || strings.Contains(combinedWeb, "sg220") || strings.Contains(combinedWeb, "sg250") || strings.Contains(combinedWeb, "sg300") || strings.Contains(combinedWeb, "sg350") || strings.Contains(combinedWeb, "cisco small business"):
			return "cisco-sg", "Cisco CBS/SG"
		case strings.Contains(combinedWeb, "cisco"):
			return "cisco-ios", "Cisco"
		case strings.Contains(combinedWeb, "tp-link") || strings.Contains(combinedWeb, "tplink") || strings.Contains(combinedWeb, "jetstream") || strings.Contains(combinedWeb, "easy smart"):
			return "tplink", "TP-Link"
		case strings.Contains(combinedWeb, "zyxel") || strings.Contains(combinedWeb, "gs1900") || strings.Contains(combinedWeb, "gs1920"):
			return "zyxel", "Zyxel"
		case strings.Contains(combinedWeb, "d-link") || strings.Contains(combinedWeb, "dlink") || strings.Contains(combinedWeb, "dgs-"):
			return "dlink", "D-Link"
		case strings.Contains(combinedWeb, "ruijie") || strings.Contains(combinedWeb, "reyee"):
			return "ruijie", "Ruijie"
		case strings.Contains(combinedWeb, "mikrotik") || strings.Contains(combinedWeb, "routeros") || strings.Contains(combinedWeb, "swos"):
			return "mikrotik", "MikroTik"
		case strings.Contains(combinedWeb, "huawei"):
			return "huawei-vrp", "Huawei"
		}
	}

	switch {
	case res.SSHOpen:
		return "unknown-ssh", "Bilinmeyen (SSH)"
	case res.HTTPSOpen || res.HTTPOpen:
		return "unknown-web", "Bilinmeyen (Web)"
	case res.TelnetOpen:
		return "unknown-telnet", "Bilinmeyen (Telnet)"
	default:
		return "unreachable", "Erişilemiyor"
	}
}
