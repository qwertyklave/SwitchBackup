package inventory

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"switchbackup/internal/detector"
	"switchbackup/internal/storage"
)

// Row represents one switch entry matching the Excel SWITCH INFO inventory table.
type Row struct {
	SwitchID     string `json:"switchId"`
	Model        string `json:"model"`
	Hostname     string `json:"hostname"`
	Vlans        string `json:"vlans"`
	MngmVlan     string `json:"mngmVlan"`
	IP           string `json:"ip"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	SerialNumber string `json:"serialNumber"`
	MACAddress   string `json:"macAddress"`
	Error        string `json:"error,omitempty"`
}

// Input describes a switch whose inventory should be collected without touching existing backup logic.
type Input struct {
	SwitchID       string
	IP             string
	Username       string
	Password       string
	EnablePassword string
	VendorID       string
	VendorLabel    string
	Protocol       string
	WebScheme      string
	WebPort        int
	SSHPort        int
	SwitchName     string
	SavedPath      string
}

var (
	ansiRe          = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][A-Za-z0-9]`)
	moreRe          = regexp.MustCompile(`(?i)(--+\s*more\s*--+|press any key to continue|----\s*more\s*----)`)
	comwarePromptRe = regexp.MustCompile(`(?m)^\s*<[^<>\r\n]{1,64}>\s*$`)
	comwareSysRe    = regexp.MustCompile(`(?m)^\s*\[[^\[\]\r\n]{1,64}\]\s*$`)

	// Config parsing regexes
	arubaSKURe         = regexp.MustCompile(`(?i)SKU Description\s+"([^"]+)"`)
	huaweiBoardTypeRe  = regexp.MustCompile(`(?im)^\s*device\s+board\s+\d+\s+board-type\s+(\S+)`)
	procurveEditorRe   = regexp.MustCompile(`(?im)^;\s*(J\w+)\s+Configuration Editor`)
	huaweiVlanBatchRe  = regexp.MustCompile(`(?im)^\s*vlan\s+batch\s+(.+)$`)
	vlanSingleBlockRe  = regexp.MustCompile(`(?im)^\s*vlan\s+(\d+(?:\s*[-,]\s*\d+)*)\s*$`)
	vlanSingleNumRe    = regexp.MustCompile(`(?im)^\s*vlan\s+(\d+)\s*$`)
	arubaMgmtVlanRe    = regexp.MustCompile(`(?im)^\s*management\s+vlan\s+(\d+)\b`)
	ifaceVlanHeaderRe  = regexp.MustCompile(`(?im)^\s*interface\s+(?:Vlanif|Vlan-interface|vlan\s*)(\d+)\b`)
	ipAddrLineRe       = regexp.MustCompile(`(?im)^\s*ip\s+(?:address|static)\s+(\d{1,3}(?:\.\d{1,3}){3})\b`)
	huaweiEngineIDRe   = regexp.MustCompile(`(?im)^\s*snmp-agent\s+local-engineid\s+[0-9a-fA-F]*([0-9a-fA-F]{12})\s*$`)
	arubaEngineIDRe    = regexp.MustCompile(`(?im)^\s*snmp-server\s+engineID\s+local\s+[0-9a-fA-F]*([0-9a-fA-F]{12})\s*$`)

	// Live hardware output parsing regexes
	macColonRe  = regexp.MustCompile(`(?i)\b([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})\b`)
	macDotRe    = regexp.MustCompile(`(?i)\b([0-9a-f]{4}[.-][0-9a-f]{4}[.-][0-9a-f]{4})\b`)
	macHP66Re   = regexp.MustCompile(`(?i)\b([0-9a-f]{6}-[0-9a-f]{6})\b`)

	// Aruba WCD XML regexes
	wcdCSPrefixRe   = regexp.MustCompile(`^(/cs[0-9a-fA-F]+/hpe|/hpe)/`)
	wcdEncEnableRe  = regexp.MustCompile(`(?is)<passwEncryptEnable>\s*([^<\s]+)\s*</passwEncryptEnable>`)
	wcdPubKeyRe     = regexp.MustCompile(`(?is)<rsaPublicKey>(.*?)</rsaPublicKey>`)
	wcdLoginTokenRe = regexp.MustCompile(`(?is)<loginToken>\s*([^<\s]*)\s*</loginToken>`)
	wcdStatusCodeRe = regexp.MustCompile(`(?is)<statusCode>\s*([^<\s]+)\s*</statusCode>`)
	wcdSysNameRe    = regexp.MustCompile(`(?is)<systemName>\s*([^<]+?)\s*</systemName>`)
	wcdSysDescrRe   = regexp.MustCompile(`(?is)<systemDescription>\s*([^<]+?)\s*</systemDescription>`)
	wcdSerialRe     = regexp.MustCompile(`(?is)<serialNumber>\s*([^<]+?)\s*</serialNumber>`)
	wcdMACRe        = regexp.MustCompile(`(?is)<MACAddress>\s*([^<]+?)\s*</MACAddress>`)
)

// Collect gathers inventory for a single switch by first parsing any saved backup config
// and then running a read-only hardware query (Web WCD or SSH) for Model, Serial Number, and MAC.
func Collect(in Input) Row {
	host, customPort := detector.ParseHostPort(in.IP)
	row := Row{
		SwitchID: in.SwitchID,
		Hostname: in.SwitchName,
		IP:       host,
		Username: in.Username,
		Password: in.Password,
	}

	// 1. Parse existing saved backup config if present (fast, non-intrusive)
	if in.SavedPath != "" {
		if data, err := os.ReadFile(in.SavedPath); err == nil && len(data) > 0 {
			ParseConfig(data, host, &row)
		}
	}

	// 2. Determine protocol if not yet detected
	proto := strings.ToLower(in.Protocol)
	webScheme := in.WebScheme
	webPort := in.WebPort
	sshPort := in.SSHPort
	vendorID := in.VendorID

	if proto == "" && webScheme == "" && sshPort == 0 {
		det := detector.Detect(in.IP)
		proto = string(det.Preferred)
		webScheme = det.WebScheme
		webPort = det.WebPort
		sshPort = det.SSHPort
		if vendorID == "" {
			vendorID = det.VendorID
		}
	}
	if sshPort == 0 && proto == "ssh" {
		if customPort > 0 {
			sshPort = customPort
		} else {
			sshPort = 22
		}
	}

	// 3. Query live hardware details (Serial Number, MAC Address, Model, and VLANs if no backup file yet)
	switch {
	case proto == "https" || proto == "http" || (proto != "ssh" && webScheme != ""):
		if webScheme == "" {
			if proto == "http" {
				webScheme, webPort = "http", 80
			} else {
				webScheme, webPort = "https", 443
			}
		}
		if err := collectArubaWeb(webScheme, host, webPort, in.Username, in.Password, &row); err != nil {
			if row.Model == "" && row.SerialNumber == "" {
				row.Error = err.Error()
			}
		}
	case proto == "ssh" || sshPort > 0:
		if sshPort <= 0 {
			sshPort = 22
		}
		if err := collectSSH(host, sshPort, in.Username, in.Password, in.EnablePassword, vendorID, &row); err != nil {
			if row.SerialNumber == "" && row.MACAddress == "" {
				row.Error = err.Error()
			}
		}
	default:
		if row.Model == "" && row.Hostname == "" {
			row.Error = "Cihaza ulaşılamadı"
		}
	}

	// Clean fallbacks
	if row.Hostname == "" {
		row.Hostname = host
	}
	if row.Model == "" && in.VendorLabel != "" {
		row.Model = in.VendorLabel
	}
	return row
}

// ParseConfig extracts Model, Hostname, VLAN list, Management VLAN, and optional fallback MAC
// from a switch configuration file.
func ParseConfig(data []byte, switchIP string, row *Row) {
	text := string(data)

	if row.Hostname == "" {
		if h := storage.ExtractHostnameFromConfig(data); h != "" {
			row.Hostname = h
		}
	}

	// Model from config
	if row.Model == "" {
		if m := arubaSKURe.FindStringSubmatch(text); len(m) >= 2 {
			row.Model = strings.TrimSpace(m[1])
		} else if m := huaweiBoardTypeRe.FindStringSubmatch(text); len(m) >= 2 {
			row.Model = "Huawei " + strings.TrimSpace(m[1])
		} else if m := procurveEditorRe.FindStringSubmatch(text); len(m) >= 2 {
			row.Model = "HPE/Aruba " + strings.TrimSpace(m[1])
		}
	}

	// VLANs extraction
	vlanSet := make(map[int]struct{})
	addVlan := func(id int) {
		if id >= 1 && id <= 4094 {
			vlanSet[id] = struct{}{}
		}
	}

	// Huawei / Comware: "vlan batch 10 30 40" or "vlan batch 10 to 15 20"
	for _, m := range huaweiVlanBatchRe.FindAllStringSubmatch(text, -1) {
		parseVlanTokenList(m[1], addVlan)
	}
	// Aruba Instant On / Cisco / CX / ProCurve: "vlan 10,20,30" or "vlan 10" or "vlan 10-15"
	for _, m := range vlanSingleBlockRe.FindAllStringSubmatch(text, -1) {
		parseVlanTokenList(m[1], addVlan)
	}

	// Management VLAN detection
	mngmVlan := ""
	if m := arubaMgmtVlanRe.FindStringSubmatch(text); len(m) >= 2 {
		mngmVlan = m[1]
		if v, err := strconv.Atoi(m[1]); err == nil {
			addVlan(v)
		}
	}

	// Scan interface Vlan / Vlanif / Vlan-interface AND HP ProCurve "vlan <id>" sections for the switch's IP
	firstIPv4Vlan := ""
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	curVlan := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if m := ifaceVlanHeaderRe.FindStringSubmatch(line); len(m) >= 2 {
			curVlan = m[1]
			if v, err := strconv.Atoi(curVlan); err == nil {
				addVlan(v)
			}
			continue
		}
		// HP 2530 / ProCurve / ArubaOS-Switch places "ip address" directly under "vlan <id>"
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if m := vlanSingleNumRe.FindStringSubmatch(line); len(m) >= 2 {
				curVlan = m[1]
				if v, err := strconv.Atoi(curVlan); err == nil {
					addVlan(v)
				}
				continue
			}
		}
		// Exit section on divider or top-level command
		if curVlan != "" && (trimmed == "#" || trimmed == "!" || trimmed == "exit" || (!strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trimmed != "")) {
			curVlan = ""
			continue
		}
		if curVlan != "" {
			if m := ipAddrLineRe.FindStringSubmatch(line); len(m) >= 2 {
				ipFound := m[1]
				if firstIPv4Vlan == "" {
					firstIPv4Vlan = curVlan
				}
				if switchIP != "" && ipFound == switchIP {
					mngmVlan = curVlan
				}
			}
		}
	}
	if mngmVlan == "" && firstIPv4Vlan != "" {
		mngmVlan = firstIPv4Vlan
	}
	if row.MngmVlan == "" && mngmVlan != "" {
		row.MngmVlan = mngmVlan
	}

	if len(vlanSet) > 0 {
		ids := make([]int, 0, len(vlanSet))
		for id := range vlanSet {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.Itoa(id)
		}
		row.Vlans = strings.Join(parts, ",")
	}

	// Fallback MAC from SNMP local-engineid (last 12 hex chars) if live query can't supply it
	if row.MACAddress == "" {
		if m := huaweiEngineIDRe.FindStringSubmatch(text); len(m) >= 2 {
			row.MACAddress = formatRawHexMAC(m[1])
		} else if m := arubaEngineIDRe.FindStringSubmatch(text); len(m) >= 2 {
			row.MACAddress = formatRawHexMAC(m[1])
		}
	}
}

func parseVlanTokenList(expr string, add func(int)) {
	// Normalize commas and "to" / "-" ranges
	norm := strings.ReplaceAll(expr, ",", " ")
	fields := strings.Fields(norm)
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			a, err1 := strconv.Atoi(parts[0])
			b, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil && a <= b && b-a <= 4094 {
				for v := a; v <= b; v++ {
					add(v)
				}
			}
			continue
		}
		v, err := strconv.Atoi(tok)
		if err != nil {
			continue
		}
		if i+2 < len(fields) && strings.EqualFold(fields[i+1], "to") {
			if endV, err2 := strconv.Atoi(fields[i+2]); err2 == nil && v <= endV && endV-v <= 4094 {
				for k := v; k <= endV; k++ {
					add(k)
				}
				i += 2
				continue
			}
		}
		add(v)
	}
}

func formatRawHexMAC(hex12 string) string {
	h := strings.ToUpper(strings.TrimSpace(hex12))
	if len(h) != 12 {
		return ""
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", h[0:2], h[2:4], h[4:6], h[6:8], h[8:10], h[10:12])
}

// NormalizeMAC converts formats like "00:11:22:33:44:55", "00-11-22-33-44-55",
// "aabb-ccdd-eeff" (Huawei/Cisco), or "70106f-123456" (HP 2530/ProCurve)
// into uppercase colon-separated "XX:XX:XX:XX:XX:XX".
func NormalizeMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if m := macColonRe.FindStringSubmatch(s); len(m) >= 2 {
		clean := strings.ReplaceAll(m[1], "-", ":")
		return strings.ToUpper(clean)
	}
	if m := macDotRe.FindStringSubmatch(s); len(m) >= 2 {
		hexOnly := strings.NewReplacer("-", "", ".", "").Replace(m[1])
		return formatRawHexMAC(hexOnly)
	}
	if m := macHP66Re.FindStringSubmatch(s); len(m) >= 2 {
		hexOnly := strings.ReplaceAll(m[1], "-", "")
		return formatRawHexMAC(hexOnly)
	}
	return ""
}

// collectArubaWeb logs into an Aruba Instant On / HPE /cs<hex>/hpe/ switch,
// fetches SystemGlobalSetting (Model, Hostname, Serial Number, MAC), optionally fetches running-config
// in RAM if VLANs weren't parsed yet, and logs out cleanly.
func collectArubaWeb(scheme, host string, port int, username, password string, row *Row) error {
	base := fmt.Sprintf("%s://%s", scheme, host)
	if port > 0 && !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
		base = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
	}

	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
		},
		DialContext:         (&net.Dialer{Timeout: 6 * time.Second}).DialContext,
		TLSHandshakeTimeout: 6 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Jar: jar, Timeout: 15 * time.Second}

	landing, err := client.Get(base + "/")
	if err != nil {
		return fmt.Errorf("web bağlantısı kurulamadı")
	}
	_, _ = io.ReadAll(io.LimitReader(landing.Body, 32768))
	landing.Body.Close()

	hpeBase := ""
	if landing.Request != nil && landing.Request.URL != nil {
		if m := wcdCSPrefixRe.FindStringSubmatch(landing.Request.URL.Path); len(m) >= 2 {
			hpeBase = m[1]
		}
	}
	if hpeBase == "" {
		// Fallback for HPE OfficeConnect 1920S (Lua Web UI) or HPE 1910/1920 (Comware 5 Web UI)
		if collectHPELuaWeb(client, base, username, password, row) {
			return nil
		}
		return fmt.Errorf("otomatik web envanteri bu modelde desteklenmiyor")
	}

	encResp, err := client.Get(base + "/device/wcd?{EncryptionSetting}")
	if err != nil {
		return fmt.Errorf("web şifreleme bilgisi alınamadı")
	}
	encBody, _ := io.ReadAll(io.LimitReader(encResp.Body, 32768))
	encResp.Body.Close()
	encXML := string(encBody)

	passwEnc := "0"
	if m := wcdEncEnableRe.FindStringSubmatch(encXML); len(m) >= 2 {
		passwEnc = strings.TrimSpace(m[1])
	}

	var loginURL string
	if passwEnc == "1" {
		km := wcdPubKeyRe.FindStringSubmatch(encXML)
		if len(km) < 2 {
			return fmt.Errorf("RSA anahtarı bulunamadı")
		}
		tok := ""
		if tm := wcdLoginTokenRe.FindStringSubmatch(encXML); len(tm) >= 2 {
			tok = strings.TrimSpace(tm[1])
		}
		credHex, err := encryptWCDCreds(km[1], username, password, tok)
		if err != nil {
			return err
		}
		loginURL = fmt.Sprintf("%s%s/config/system.xml?action=login&cred=%s", base, hpeBase, credHex)
	} else {
		loginURL = fmt.Sprintf("%s%s/config/system.xml?action=login&user=%s&password=%s&ssd=true&",
			base, hpeBase, jsEncodeURI(strings.TrimSpace(username)), jsEncodeURI(password))
	}

	lr, err := client.Get(loginURL)
	if err != nil {
		return fmt.Errorf("web girişi başarısız")
	}
	lBody, _ := io.ReadAll(io.LimitReader(lr.Body, 16384))
	lr.Body.Close()

	sc := ""
	if m := wcdStatusCodeRe.FindStringSubmatch(string(lBody)); len(m) >= 2 {
		sc = strings.TrimSpace(m[1])
	}
	switch sc {
	case "0", "9", "10", "12", "13", "14":
		defer func() {
			if outR, err := client.Get(fmt.Sprintf("%s%s/config/system.xml?action=logout", base, hpeBase)); err == nil {
				_, _ = io.ReadAll(io.LimitReader(outR.Body, 4096))
				outR.Body.Close()
			}
		}()
	case "4":
		return fmt.Errorf("kullanıcı adı veya şifre hatalı")
	case "5":
		return fmt.Errorf("switch'te çok fazla açık oturum var")
	default:
		return fmt.Errorf("web oturumu açılamadı")
	}

	// Fetch SystemGlobalSetting for Model, Serial Number, MAC Address, Hostname
	if sr, err := client.Get(fmt.Sprintf("%s%s/wcd?{SystemGlobalSetting}", base, hpeBase)); err == nil {
		sb, _ := io.ReadAll(io.LimitReader(sr.Body, 65536))
		sr.Body.Close()
		sysXML := string(sb)

		if m := wcdSysNameRe.FindStringSubmatch(sysXML); len(m) >= 2 && row.Hostname == "" {
			row.Hostname = strings.TrimSpace(m[1])
		}
		if m := wcdSysDescrRe.FindStringSubmatch(sysXML); len(m) >= 2 {
			descr := strings.TrimSpace(m[1])
			if idx := strings.IndexByte(descr, ','); idx > 0 {
				descr = strings.TrimSpace(descr[:idx])
			}
			if descr != "" {
				row.Model = descr
			}
		}
		if m := wcdSerialRe.FindStringSubmatch(sysXML); len(m) >= 2 {
			row.SerialNumber = strings.TrimSpace(m[1])
		}
		if m := wcdMACRe.FindStringSubmatch(sysXML); len(m) >= 2 {
			if mac := NormalizeMAC(m[1]); mac != "" {
				row.MACAddress = mac
			}
		}
	}

	// If VLANs / MngmVlan weren't parsed from a saved backup yet, read running-config transiently in RAM
	if row.Vlans == "" || row.MngmVlan == "" {
		if cr, err := client.Get(fmt.Sprintf("%s%s/http_download?action=2&ssd=4", base, hpeBase)); err == nil {
			cb, _ := io.ReadAll(io.LimitReader(cr.Body, 2*1024*1024))
			cr.Body.Close()
			if len(cb) >= 120 {
				ParseConfig(cb, host, row)
			}
		}
	}
	return nil
}

// collectHPELuaWeb attempts read-only system info extraction on HPE OfficeConnect 1920S (Lua UI).
func collectHPELuaWeb(client *http.Client, base, username, password string, row *Row) bool {
	loggedIn := false
	for _, ep := range []string{"/htdocs/login/login.lua", "/htdocs/lua/ajax/login_ajax.lua"} {
		resp, err := client.PostForm(base+ep, url.Values{
			"username": {username},
			"password": {password},
			"submit":   {"Login"},
		})
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusFound {
			low := strings.ToLower(string(b))
			if !strings.Contains(low, "invalid username") && !strings.Contains(low, "login failed") {
				loggedIn = true
				break
			}
		}
	}
	if !loggedIn {
		return false
	}

	gotAny := false
	for _, ep := range []string{"/htdocs/pages/base/sysinfo.lua", "/htdocs/lua/ajax/sysinfo_ajax.lua"} {
		resp, err := client.Get(base + ep)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(b) < 32 {
			continue
		}
		// Strip HTML tags to reuse structured key:value hardware parsers cleanly
		plain := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(string(b), " ")
		ParseHardwareOutput(plain, row)
		if row.Model != "" || row.SerialNumber != "" || row.MACAddress != "" {
			gotAny = true
		}
	}
	return gotAny
}

func jsEncodeURI(s string) string {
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

func encryptWCDCreds(pemStr, username, password, loginToken string) (string, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return "", fmt.Errorf("RSA anahtarı çözümlenemedi")
	}
	var pub *rsa.PublicKey
	if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		pub = k
	} else if anyK, err2 := x509.ParsePKIXPublicKey(block.Bytes); err2 == nil {
		if rk, ok := anyK.(*rsa.PublicKey); ok {
			pub = rk
		}
	}
	if pub == nil {
		return "", fmt.Errorf("RSA anahtar biçimi geçersiz")
	}
	payload := fmt.Sprintf("user=%s&password=%s&ssd=true&token=%s&",
		jsEncodeURI(strings.TrimSpace(username)), jsEncodeURI(password), loginToken)
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(payload))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ct), nil
}

// collectSSH opens a dedicated read-only SSH session to query Model, Serial Number, and MAC Address.
func collectSSH(host string, port int, username, password, enablePassword, hintedVendor string, row *Row) error {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	cfg := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = password
				}
				return ans, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec
		Timeout:         10 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{
				"curve25519-sha256", "curve25519-sha256@libssh.org",
				"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
				"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
				"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha256",
				"diffie-hellman-group-exchange-sha1",
			},
			Ciphers: []string{
				"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
				"aes128-ctr", "aes192-ctr", "aes256-ctr",
				"aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc",
			},
			MACs: []string{
				"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
				"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1", "hmac-sha1-96",
			},
		},
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA, ssh.KeyAlgoDSA,
		},
	}

	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return fmt.Errorf("SSH bağlantı hatası")
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("SSH oturumu açılamadı")
	}
	defer session.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 115200,
		ssh.TTY_OP_OSPEED: 115200,
	}
	if err := session.RequestPty("vt100", 50, 200, modes); err != nil {
		return err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return err
	}
	if err := session.Shell(); err != nil {
		return err
	}

	var mu sync.Mutex
	var buf bytes.Buffer
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, err := stdout.Read(tmp)
			if n > 0 {
				mu.Lock()
				buf.Write(tmp[:n])
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()

	readStr := func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
	resetBuf := func() {
		mu.Lock()
		buf.Reset()
		mu.Unlock()
	}
	waitQuiet := func(maxWait, quiet time.Duration) string {
		deadline := time.Now().Add(maxWait)
		lastLen := 0
		lastMoreLen := 0
		lastCh := time.Now()
		for time.Now().Before(deadline) {
			cur := readStr()
			if len(cur) != lastLen {
				lastLen = len(cur)
				lastCh = time.Now()
				tail := cur
				if len(tail) > 160 {
					tail = tail[len(tail)-160:]
				}
				if strings.Contains(strings.ToLower(tail), "press any key to continue") {
					_, _ = io.WriteString(stdin, "\r\n")
					time.Sleep(200 * time.Millisecond)
				} else if moreRe.MatchString(tail) && len(cur) != lastMoreLen {
					lastMoreLen = len(cur)
					_, _ = io.WriteString(stdin, " ")
					time.Sleep(120 * time.Millisecond)
				}
			} else if lastLen > 0 && time.Since(lastCh) >= quiet {
				return cur
			}
			time.Sleep(100 * time.Millisecond)
		}
		return readStr()
	}
	runCmd := func(cmd string, maxWait time.Duration) string {
		resetBuf()
		_, _ = io.WriteString(stdin, cmd+"\r\n")
		return cleanTerm(waitQuiet(maxWait, 600*time.Millisecond))
	}

	intro := cleanTerm(waitQuiet(3500*time.Millisecond, 500*time.Millisecond))
	banner := strings.ToLower(string(client.ServerVersion()))
	isComwareOrHuawei := comwarePromptRe.MatchString(intro) || comwareSysRe.MatchString(intro) ||
		strings.Contains(banner, "comware") || strings.Contains(banner, "huawei") ||
		hintedVendor == "hpe-comware" || hintedVendor == "huawei-vrp"

	if isComwareOrHuawei {
		_ = runCmd("screen-length 0 temporary", 1500*time.Millisecond)
		_ = runCmd("screen-length disable", 1500*time.Millisecond)

		var combined strings.Builder
		// Covers Huawei VRP V5, Huawei VRP V8 / V600R02x (all S/CE models), HPE Comware 5/7, and HPE V1910/1920
		if enablePassword != "" {
			r1 := strings.ToLower(runCmd("_cmdline-mode on", 2*time.Second))
			if strings.Contains(r1, "continue") || strings.Contains(r1, "[y/n]") {
				r2 := strings.ToLower(runCmd("y", 2*time.Second))
				if strings.Contains(r2, "password") {
					_ = runCmd(enablePassword, 2*time.Second)
				}
			}
		}
		for _, cmd := range []string{
			"display esn",
			"display device esn",
			"display device manuinfo",
			"display device manufacture-info",
			"display elabel brief",
			"display bridge mac-address",
			"display version",
			"summary",
		} {
			combined.WriteString(runCmd(cmd, 3500*time.Millisecond))
			combined.WriteString("\n")
		}
		ParseHardwareOutput(combined.String(), row)

		// If user didn't run Backup first, fetch VLANs/MngmVlan in RAM
		if row.Vlans == "" || row.MngmVlan == "" {
			cfgOut := runCmd("display current-configuration", 18*time.Second)
			if len(cfgOut) > 120 {
				ParseConfig([]byte(cfgOut), host, row)
			}
		}
	} else {
		if strings.HasSuffix(strings.TrimSpace(intro), ">") {
			resp := runCmd("enable", 2*time.Second)
			if strings.Contains(strings.ToLower(resp), "password") && enablePassword != "" {
				_ = runCmd(enablePassword, 2*time.Second)
			}
		}
		_ = runCmd("no page", 1500*time.Millisecond)
		_ = runCmd("terminal length 0", 1500*time.Millisecond)

		var combined strings.Builder
		// Covers HP 2530/2930F (ProCurve), ArubaOS-CX 6000/6001/6100/6200/6300, Cisco IOS/Catalyst/CBS
		for _, cmd := range []string{
			"show system",
			"show modules",
			"show version",
			"show inventory",
		} {
			combined.WriteString(runCmd(cmd, 3500*time.Millisecond))
			combined.WriteString("\n")
		}
		ParseHardwareOutput(combined.String(), row)

		if row.Vlans == "" || row.MngmVlan == "" {
			cfgOut := runCmd("show running-config", 18*time.Second)
			if len(cfgOut) > 120 {
				ParseConfig([]byte(cfgOut), host, row)
			}
		}
	}

	_, _ = io.WriteString(stdin, "\r\nexit\r\n")
	return nil
}

func cleanTerm(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

var (
	serialPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?im)\bESN(?:\s+of\s+[^:\r\n]{1,40})?\s*[:=]\s*([A-Za-z0-9_-]{8,32})`),
		regexp.MustCompile(`(?im)\bESN\b[^\n]*\n[- \t]*\n?\s*\d+\s+([A-Z0-9]{10,24})\b`),
		regexp.MustCompile(`(?im)DEVICE_SERIAL_NUMBER\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)Manu_Serial_Number\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)Serial\s*(?:Number|Nbr|#)\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)System\s+serial\s+number\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)Processor\s+board\s+ID\s+([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)BarCode\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
		regexp.MustCompile(`(?im)^\s*\d+\s+(?:Master|Standby|Slave|S\d{3,4}\S*|CE\d{4}\S*)\s+([A-Z0-9]{10,24})\b`),
		regexp.MustCompile(`(?im)\bSN\s*[:=]\s*([A-Za-z0-9_-]{6,32})`),
	}
	macLinePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?im)System\s+bridge\s+MAC\s+address\s*[:=]\s*([0-9a-fA-F:.-]{12,17})`),
		regexp.MustCompile(`(?im)Base\s+(?:ethernet\s+)?MAC\s+Addr(?:ess)?\s*[:=]\s*([0-9a-fA-F:.-]{12,17})`),
		regexp.MustCompile(`(?im)System\s+MAC\s+Addr(?:ess)?\s*[:=]\s*([0-9a-fA-F:.-]{12,17})`),
		regexp.MustCompile(`(?im)MAC_ADDRESS\s*[:=]\s*([0-9a-fA-F:.-]{12,17})`),
		regexp.MustCompile(`(?im)MAC\s+Addr(?:ess)?\s*[:=]\s*([0-9a-fA-F:.-]{12,17})`),
	}
	huaweiModelRe     = regexp.MustCompile(`(?im)^\s*(?:HUAWEI|Quidway)\s+(S\d{3,4}[A-Za-z0-9-]*|CE\d{4}[A-Za-z0-9-]*|CloudEngine\s+\S+)`)
	huaweiModelBareRe = regexp.MustCompile(`(?im)\b((?:S\d{4}|CE\d{4})-[A-Za-z0-9-]+)\b`)
	procurveChassisRe = regexp.MustCompile(`(?im)^\s*Chassis:\s*([^\r\n]+?)(?:\s+Serial\s+Number|$)`)
	ciscoPIDRe        = regexp.MustCompile(`(?im)\bPID:\s*([A-Za-z0-9_-]{4,40})\b`)
	modelLinePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?im)^\s*Product\s+Name\s*[:=]\s*(.+)$`),
		regexp.MustCompile(`(?im)^\s*DEVICE_NAME\s*[:=]\s*(.+)$`),
		regexp.MustCompile(`(?im)^\s*Model\s+number\s*[:=]\s*(.+)$`),
		regexp.MustCompile(`(?im)^\s*(?:HPE?|Aruba)\s+((?:OfficeConnect|Instant On|V?1910|1920|1950|2530|2540|2620|2920|2930|3810|5130|5140|5400|5510|5520|5700|5900|6000|6001|6100|6200|6300|6400|8325|8360)[^\r\n]{1,80})`),
		regexp.MustCompile(`(?im)^\s*cisco\s+(WS-C\S+|C\d{4}\S*|CBS\S+|SG\S+)`),
	}
)

// ParseHardwareOutput extracts Serial Number, MAC Address, and Model from CLI command outputs.
func ParseHardwareOutput(output string, row *Row) {
	if row.SerialNumber == "" {
		for _, re := range serialPatterns {
			if m := re.FindStringSubmatch(output); len(m) >= 2 {
				val := strings.TrimSpace(m[1])
				if val != "" && !strings.EqualFold(val, "none") && !strings.EqualFold(val, "unknown") && !strings.EqualFold(val, "null") {
					row.SerialNumber = val
					break
				}
			}
		}
	}

	// Authoritative MAC from hardware output overrides any SNMP engineid fallback
	for _, re := range macLinePatterns {
		if m := re.FindStringSubmatch(output); len(m) >= 2 {
			if mac := NormalizeMAC(m[1]); mac != "" {
				row.MACAddress = mac
				break
			}
		}
	}

	// Prefer full hardware Model over abbreviated config-only model (e.g., "HPE/Aruba J9772A" -> "HPE 2530-48G-PoEP J9772A")
	if row.Model == "" || strings.HasPrefix(row.Model, "HPE/Aruba J") {
		if m := huaweiModelRe.FindStringSubmatch(output); len(m) >= 2 {
			row.Model = "Huawei " + strings.TrimSpace(m[1])
		} else if m := procurveChassisRe.FindStringSubmatch(output); len(m) >= 2 {
			row.Model = "HPE " + strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
		} else {
			found := ""
			for _, re := range modelLinePatterns {
				if m := re.FindStringSubmatch(output); len(m) >= 2 {
					val := strings.TrimSpace(m[1])
					if val != "" {
						found = val
						break
					}
				}
			}
			if found == "" {
				if m := huaweiModelBareRe.FindStringSubmatch(output); len(m) >= 2 {
					found = "Huawei " + strings.TrimSpace(m[1])
				} else if m := ciscoPIDRe.FindStringSubmatch(output); len(m) >= 2 {
					found = "Cisco " + strings.TrimSpace(m[1])
				}
			}
			if found != "" {
				row.Model = found
			}
		}
	}
}
