package sshbackup

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"switchbackup/internal/storage"
)

// BackupResult contains the fetched switch configuration and metadata.
type BackupResult struct {
	Hostname    string
	VendorID    string
	VendorLabel string
	Extension   string
	Data        []byte
	Protocol    string // "ssh" or "telnet"
}

// RestrictedCLIError indicates an HPE V1910/1910/1920 Comware 5.20 switch whose SSH
// shell starts in restricted menu mode (summary/ipsetup only) without display current-configuration.
type RestrictedCLIError struct {
	Hostname    string
	VendorID    string
	VendorLabel string
}

func (e *RestrictedCLIError) Error() string {
	return fmt.Sprintf("%s kısıtlı SSH menüsünde — Web arayüzü veya Enable Şifresi ile yedeklenmeli", e.VendorLabel)
}

var (
	ansiRe          = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][A-Za-z0-9]`)
	moreRe          = regexp.MustCompile(`(?i)(--+\s*more\s*--+|press any key to continue|----\s*more\s*----)`)
	comwarePromptRe = regexp.MustCompile(`(?m)^\s*<[^<>\r\n]{1,64}>\s*$`)
	comwareSysRe    = regexp.MustCompile(`(?m)^\s*\[[^\[\]\r\n]{1,64}\]\s*$`)
	strictPromptRe  = regexp.MustCompile(`(?m)^\s*(?:<[^<>\r\n]{1,64}>|\[[^\[\]\r\n]{1,64}\]|[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:\([^)]+\))?\s*[>#\$])\s*$`)
)

// supportedKex includes modern and legacy algorithms required by older switches.
var supportedKex = []string{
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group14-sha256",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group1-sha1",
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group-exchange-sha1",
}

var supportedCiphers = []string{
	"chacha20-poly1305@openssh.com",
	"aes128-gcm@openssh.com",
	"aes256-gcm@openssh.com",
	"aes128-ctr",
	"aes192-ctr",
	"aes256-ctr",
	"aes128-cbc",
	"aes192-cbc",
	"aes256-cbc",
	"3des-cbc",
}

var supportedMACs = []string{
	"hmac-sha2-256-etm@openssh.com",
	"hmac-sha2-512-etm@openssh.com",
	"hmac-sha2-256",
	"hmac-sha2-512",
	"hmac-sha1",
	"hmac-sha1-96",
}

var supportedHostKeyAlgos = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSA,
	ssh.KeyAlgoDSA,
}

// BackupSSH connects via SSH (supporting legacy algorithms), detects the vendor from
// banner/prompt, disables pagination, exports running config, and returns clean data.
func BackupSSH(host string, port int, username, password, enablePassword, hintedVendor string) (*BackupResult, error) {
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	config := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = password
				}
				return answers, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec
		Timeout:         10 * time.Second,
		Config: ssh.Config{
			KeyExchanges: supportedKex,
			Ciphers:      supportedCiphers,
			MACs:         supportedMACs,
		},
		HostKeyAlgorithms: supportedHostKeyAlgos,
	}

	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return nil, fmt.Errorf("SSH bağlantı hatası: %w", err)
	}
	defer client.Close()

	banner := string(client.ServerVersion())
	vendorID := hintedVendor

	// MikroTik works cleanest via exec channel
	if strings.Contains(strings.ToLower(banner), "rosssh") || vendorID == "mikrotik" {
		if res, err := execSimple(client, "/export", "mikrotik", "MikroTik RouterOS", ".rsc", host); err == nil && len(res.Data) > 20 {
			res.Protocol = "ssh"
			return res, nil
		}
	}

	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("SSH oturum açılamadı: %w", err)
	}
	defer session.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 115200,
		ssh.TTY_OP_OSPEED: 115200,
	}
	if err := session.RequestPty("vt100", 50, 200, modes); err != nil {
		return nil, fmt.Errorf("PTY hatası: %w", err)
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := session.Shell(); err != nil {
		return nil, fmt.Errorf("SSH shell başlatılamadı: %w", err)
	}

	return runInteractiveBackup(stdin, stdout, banner, vendorID, enablePassword, host, "ssh")
}

// BackupTelnet provides a fallback automated backup for legacy Telnet-only switches.
func BackupTelnet(host string, port int, username, password, enablePassword, hintedVendor string) (*BackupResult, error) {
	if port <= 0 {
		port = 23
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("Telnet bağlantı hatası: %w", err)
	}
	defer conn.Close()

	// Negotiate simple Telnet IAC responses in a wrapper
	tc := &telnetConn{conn: conn}
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))

	initial, _ := readUntilAny(tc, 4*time.Second, []string{"username:", "login:", "user:", "password:", ">", "#"})
	lowInit := strings.ToLower(initial)

	if strings.Contains(lowInit, "username:") || strings.Contains(lowInit, "login:") || strings.Contains(lowInit, "user:") {
		_, _ = io.WriteString(tc, username+"\r\n")
		afterUser, _ := readUntilAny(tc, 4*time.Second, []string{"password:", ">", "#"})
		if strings.Contains(strings.ToLower(afterUser), "password:") {
			_, _ = io.WriteString(tc, password+"\r\n")
			afterPass, _ := readUntilAny(tc, 5*time.Second, []string{">", "#", "press any key", "login incorrect", "authentication failed"})
			lowAfter := strings.ToLower(afterPass)
			if strings.Contains(lowAfter, "incorrect") || strings.Contains(lowAfter, "failed") || strings.Contains(lowAfter, "invalid") {
				return nil, fmt.Errorf("Telnet kimlik doğrulama başarısız")
			}
		}
	} else if strings.Contains(lowInit, "password:") {
		_, _ = io.WriteString(tc, password+"\r\n")
		_, _ = readUntilAny(tc, 4*time.Second, []string{">", "#", "press any key"})
	}

	return runInteractiveBackup(tc, tc, initial, hintedVendor, enablePassword, host, "telnet")
}

func execSimple(client *ssh.Client, cmd, vendorID, vendorLabel, ext, host string) (*BackupResult, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()

	out, err := session.Output(cmd)
	if err != nil {
		return nil, err
	}
	cleaned := cleanConfigOutput(string(out), cmd)
	if len(strings.TrimSpace(cleaned)) < 15 {
		return nil, fmt.Errorf("boş çıktı")
	}
	hostname := storage.ExtractHostnameFromConfig([]byte(cleaned))
	if hostname == "" {
		hostname = host
	}
	return &BackupResult{
		Hostname:    hostname,
		VendorID:    vendorID,
		VendorLabel: vendorLabel,
		Extension:   ext,
		Data:        []byte(cleaned),
	}, nil
}

type streamBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *streamBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *streamBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *streamBuf) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Reset()
}

func runInteractiveBackup(stdin io.Writer, stdout io.Reader, banner, hintedVendor, enablePassword, host, proto string) (*BackupResult, error) {
	sb := &streamBuf{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				_, _ = sb.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// Wait for initial banner/prompt and handle Aruba "Press any key" + Huawei password-change nag prompts
	waitQuiet := func(maxWait, quiet time.Duration) string {
		deadline := time.Now().Add(maxWait)
		lastLen := 0
		lastChange := time.Now()
		answeredNag := false
		for time.Now().Before(deadline) {
			cur := sb.String()
			if len(cur) != lastLen {
				lastLen = len(cur)
				lastChange = time.Now()
				low := strings.ToLower(cur)
				if strings.Contains(low, "press any key to continue") {
					_, _ = io.WriteString(stdin, "\r\n")
					time.Sleep(300 * time.Millisecond)
				} else if !answeredNag && (strings.Contains(low, "change now? [y/n]") || strings.Contains(low, "modify the password") || strings.Contains(low, "change the password? [y/n]")) {
					answeredNag = true
					_, _ = io.WriteString(stdin, "n\r\n")
					time.Sleep(400 * time.Millisecond)
				}
			} else if lastLen > 0 && time.Since(lastChange) >= quiet {
				return cur
			}
			time.Sleep(100 * time.Millisecond)
		}
		return sb.String()
	}

	intro := waitQuiet(4*time.Second, 600*time.Millisecond)
	introClean := stripANSI(intro)

	// Send newline to reveal prompt if needed
	if strings.TrimSpace(introClean) == "" {
		_, _ = io.WriteString(stdin, "\r\n")
		introClean = stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond))
	}

	vendorID, vendorLabel, disableCmds, backupCmd, ext := selectProfile(banner, introClean, hintedVendor)

	// Handle privileged enable mode if prompt ends with '>' (excluding Comware/Huawei/MikroTik user view <Host>)
	prompt := extractPrompt(introClean)
	trimmedIntro := strings.TrimSpace(introClean)
	if strings.HasSuffix(trimmedIntro, ">") && !comwarePromptRe.MatchString(introClean) && vendorID != "hpe-comware" && vendorID != "huawei-vrp" && vendorID != "mikrotik" {
		sb.Reset()
		_, _ = io.WriteString(stdin, "enable\r\n")
		resp := stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond))
		if strings.Contains(strings.ToLower(resp), "password") && enablePassword != "" {
			sb.Reset()
			_, _ = io.WriteString(stdin, enablePassword+"\r\n")
			resp = stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond))
		}
		if p := extractPrompt(resp); p != "" {
			prompt = p
		}
		// Re-check profile after enable in case prompt changed
		if comwarePromptRe.MatchString(resp) || comwareSysRe.MatchString(resp) {
			vendorID, vendorLabel, disableCmds, backupCmd, ext = selectProfile(banner, resp, hintedVendor)
		}
	}

	// Execute primary backup command with pagination handling
	cleaned := execInteractiveCommand(stdin, sb, waitQuiet, disableCmds, backupCmd)

	// If Comware/Huawei prompt returned an error, check for HPE V1910 / 1910 / 1920 restricted menu CLI
	if !isValidConfigOutput(cleaned) && (comwarePromptRe.MatchString(introClean) || vendorID == "hpe-comware" || vendorID == "huawei-vrp") {
		// If the user explicitly supplied an Enable/CLI unlock password, try unlocking Comware full CLI
		if enablePassword != "" {
			sb.Reset()
			_, _ = io.WriteString(stdin, "_cmdline-mode on\r\n")
			r1 := strings.ToLower(stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond)))
			if strings.Contains(r1, "continue") || strings.Contains(r1, "[y/n]") {
				sb.Reset()
				_, _ = io.WriteString(stdin, "y\r\n")
				r2 := strings.ToLower(stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond)))
				if strings.Contains(r2, "password") {
					sb.Reset()
					_, _ = io.WriteString(stdin, enablePassword+"\r\n")
					_ = waitQuiet(2500*time.Millisecond, 500*time.Millisecond)
					unlocked := execInteractiveCommand(stdin, sb, waitQuiet, []string{"screen-length disable"}, "display current-configuration")
					if isValidConfigOutput(unlocked) {
						cleaned = unlocked
						vendorID = "hpe-comware"
						vendorLabel = "HPE Comware"
						ext = ".cfg"
					}
				}
			}
		}

		// Still invalid? Probe `summary` to detect HPE V1910 / 1910 / 1920 restricted menu CLI cleanly
		if !isValidConfigOutput(cleaned) {
			sb.Reset()
			_, _ = io.WriteString(stdin, "summary\r\n")
			sumOut := stripANSI(waitQuiet(3*time.Second, 600*time.Millisecond))
			lowSum := strings.ToLower(sumOut)
			if strings.Contains(lowSum, "select menu option") || strings.Contains(lowSum, "v1910") || strings.Contains(lowSum, "1910-") || strings.Contains(lowSum, "1920-") || strings.Contains(lowSum, "comware software, version 5.") {
				_, _ = io.WriteString(stdin, "\r\nquit\r\n")
				vID, vLabel := "hpe-1910", "HPE V1910 / 1910"
				if strings.Contains(lowSum, "1920") {
					vID, vLabel = "hpe-1920", "HPE 1920 Series"
				}
				return nil, &RestrictedCLIError{
					Hostname:    prompt,
					VendorID:    vID,
					VendorLabel: vLabel,
				}
			}
		}
	}

	// Automatic in-session fallback to opposite vendor CLI family if primary output looks invalid
	if !isValidConfigOutput(cleaned) {
		var altVendorID, altLabel, altCmd string
		var altDisable []string
		if backupCmd == "display current-configuration" {
			altVendorID = "generic-ssh"
			altLabel = "SSH Switch"
			altDisable = []string{"terminal length 0", "no page"}
			altCmd = "show running-config"
		} else {
			altVendorID = "hpe-comware"
			altLabel = "HPE Comware / Huawei"
			altDisable = []string{"screen-length disable", "screen-length 0 temporary"}
			altCmd = "display current-configuration"
		}
		altCleaned := execInteractiveCommand(stdin, sb, waitQuiet, altDisable, altCmd)
		if isValidConfigOutput(altCleaned) {
			cleaned = altCleaned
			vendorID = altVendorID
			vendorLabel = altLabel
			ext = ".cfg"
		}
	}

	_, _ = io.WriteString(stdin, "\r\nexit\r\n")

	if !isValidConfigOutput(cleaned) {
		return nil, fmt.Errorf("geçerli switch konfigürasyonu alınamadı (cihaz hata döndürdü veya çıktı çok kısa: %s)", vendorLabel)
	}

	// Refine vendor label from actual config content (distinguish Huawei VRP vs HPE Comware accurately)
	lowCfg := strings.ToLower(cleaned)
	if vendorID == "hpe-comware" && (strings.Contains(lowCfg, "huawei") || strings.Contains(lowCfg, "vrpv") || strings.Contains(lowCfg, "vlan batch") || strings.Contains(lowCfg, "interface vlanif") || strings.Contains(lowCfg, "!software version v")) {
		vendorID = "huawei-vrp"
		vendorLabel = "Huawei VRP"
	}

	// Double check hostname from config content first, then CLI prompt, then IP
	hostname := storage.ExtractHostnameFromConfig([]byte(cleaned))
	if hostname == "" && prompt != "" {
		hostname = prompt
	}
	if hostname == "" {
		hostname = host
	}

	return &BackupResult{
		Hostname:    hostname,
		VendorID:    vendorID,
		VendorLabel: vendorLabel,
		Extension:   ext,
		Data:        []byte(cleaned),
		Protocol:    proto,
	}, nil
}

func execInteractiveCommand(stdin io.Writer, sb *streamBuf, waitQuiet func(maxWait, quiet time.Duration) string, disableCmds []string, backupCmd string) string {
	// Disable pagination cleanly; if the first command succeeds without error on Huawei/Comware, skip redundant variants
	for _, cmd := range disableCmds {
		sb.Reset()
		_, _ = io.WriteString(stdin, cmd+"\r\n")
		resp := strings.ToLower(stripANSI(waitQuiet(2500*time.Millisecond, 500*time.Millisecond)))
		if (cmd == "screen-length 0 temporary" || cmd == "screen-length disable") &&
			!strings.Contains(resp, "unrecognized") && !strings.Contains(resp, "error") && !strings.Contains(resp, "invalid") {
			break
		}
	}
	time.Sleep(250 * time.Millisecond)

	// Execute backup command and automatically advance any ---- More ---- / --More-- prompts
	sb.Reset()
	_, _ = io.WriteString(stdin, backupCmd+"\r\n")

	deadline := time.Now().Add(60 * time.Second)
	lastLen := 0
	lastChange := time.Now()
	lastMoreLen := 0
	for time.Now().Before(deadline) {
		cur := sb.String()
		if len(cur) != lastLen {
			lastLen = len(cur)
			lastChange = time.Now()
			tail := cur
			if len(tail) > 160 {
				tail = tail[len(tail)-160:]
			}
			if moreRe.MatchString(tail) && len(cur) != lastMoreLen {
				lastMoreLen = len(cur)
				_, _ = io.WriteString(stdin, " ")
				time.Sleep(120 * time.Millisecond)
				continue
			}
		} else if lastLen > 0 {
			quietFor := time.Since(lastChange)
			if quietFor >= 2000*time.Millisecond && endsWithPrompt(cur) {
				break
			}
			if quietFor >= 3500*time.Millisecond {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	return cleanConfigOutput(sb.String(), backupCmd)
}

func endsWithPrompt(raw string) bool {
	s := strings.TrimRight(stripANSI(raw), " \t\r\n")
	if s == "" {
		return false
	}
	idx := strings.LastIndexByte(s, '\n')
	lastLine := s
	if idx >= 0 {
		lastLine = s[idx+1:]
	}
	return strictPromptRe.MatchString(lastLine)
}

func isValidConfigOutput(cleaned string) bool {
	trimmed := strings.TrimSpace(cleaned)
	if len(trimmed) < 120 {
		return false
	}

	nonEmpty := 0
	for _, line := range strings.Split(trimmed, "\n") {
		if strings.TrimSpace(line) != "" {
			nonEmpty++
		}
	}
	if nonEmpty < 4 {
		return false
	}

	// Large output containing real switch config keywords is valid even if a prior pagination command echoed an error
	lowFull := strings.ToLower(trimmed)
	if len(trimmed) >= 600 && (strings.Contains(lowFull, "interface ") || strings.Contains(lowFull, "vlan ") || strings.Contains(lowFull, "sysname ") || strings.Contains(lowFull, "hostname ")) {
		return true
	}

	head := trimmed
	if len(head) > 500 {
		head = head[:500]
	}
	low := strings.ToLower(head)
	errorMarkers := []string{
		"unrecognized command",
		"invalid input detected",
		"unknown command",
		"incomplete command",
		"ambiguous command",
		"syntax error",
		"command not found",
		"bad command",
		"wrong parameter",
		"too many parameters",
		"permission denied",
		"not authorized",
		"authorization failed",
		"% invalid",
		"% unknown",
		"% incomplete",
	}
	for _, marker := range errorMarkers {
		if strings.Contains(low, marker) {
			return false
		}
	}
	return true
}

func selectProfile(banner, introClean, hintedVendor string) (vendorID, label string, disableCmds []string, backupCmd, ext string) {
	b := strings.ToLower(banner)
	intro := strings.ToLower(introClean)
	h := strings.ToLower(hintedVendor)
	hasComwarePrompt := comwarePromptRe.MatchString(introClean) || comwareSysRe.MatchString(introClean)

	switch {
	case hasComwarePrompt || strings.Contains(b, "comware") || strings.Contains(intro, "comware") || strings.Contains(intro, "sysname") || strings.Contains(intro, "h3c") || h == "hpe-comware":
		if strings.Contains(b, "huawei") || strings.Contains(intro, "huawei") || strings.Contains(intro, "vrp") || strings.Contains(intro, "vty users") || h == "huawei-vrp" {
			return "huawei-vrp", "Huawei VRP", []string{"screen-length 0 temporary", "screen-length disable"}, "display current-configuration", ".cfg"
		}
		return "hpe-comware", "HPE Comware", []string{"screen-length 0 temporary", "screen-length disable"}, "display current-configuration", ".cfg"
	case strings.Contains(b, "huawei") || strings.Contains(intro, "huawei") || strings.Contains(intro, "vrp") || h == "huawei-vrp":
		return "huawei-vrp", "Huawei VRP", []string{"screen-length 0 temporary", "screen-length disable"}, "display current-configuration", ".cfg"
	case strings.Contains(b, "arubaos-cx") || strings.Contains(intro, "arubaos-cx") || strings.Contains(b, "aoscx") || h == "aruba-cx":
		return "aruba-cx", "Aruba CX", []string{"no page"}, "show running-config", ".cfg"
	case strings.Contains(b, "procurve") || strings.Contains(intro, "procurve") || strings.Contains(b, "aruba") || strings.Contains(b, "mocana") || h == "hpe-procurve":
		return "hpe-procurve", "HPE/Aruba ProCurve", []string{"no page"}, "show running-config", ".cfg"
	case strings.Contains(b, "junos") || strings.Contains(intro, "junos") || strings.Contains(b, "juniper") || h == "juniper":
		return "juniper", "Juniper Junos", nil, "show configuration | display set | no-more", ".conf"
	case strings.Contains(b, "mikrotik") || strings.Contains(intro, "mikrotik") || strings.Contains(b, "routeros") || h == "mikrotik":
		return "mikrotik", "MikroTik RouterOS", nil, "/export", ".rsc"
	case strings.Contains(b, "ruijie") || strings.Contains(intro, "ruijie") || h == "ruijie":
		return "ruijie", "Ruijie", []string{"terminal length 0"}, "show running-config", ".cfg"
	case strings.Contains(b, "cisco") || strings.Contains(intro, "cisco") || h == "cisco-ios" || h == "cisco-sg":
		return "cisco-ios", "Cisco IOS/CBS", []string{"terminal length 0"}, "show running-config", ".cfg"
	default:
		// Generic IOS-like fallback works across HPE, Aruba, Cisco, TP-Link, D-Link, Zyxel
		return "generic-ssh", "SSH Switch", []string{"terminal length 0", "no page"}, "show running-config", ".cfg"
	}
}

func stripANSI(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	// Resolve backspace characters emitted by Comware/Huawei after pagination prompts
	if strings.ContainsRune(s, '\x08') {
		var out []rune
		for _, r := range s {
			if r == '\x08' {
				if len(out) > 0 && out[len(out)-1] != '\n' {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, r)
		}
		s = string(out)
	}
	return s
}

func cleanConfigOutput(raw, backupCmd string) string {
	s := stripANSI(raw)
	s = moreRe.ReplaceAllString(s, "")
	lines := strings.Split(s, "\n")

	var out []string
	started := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !started {
			if strings.Contains(trimmed, backupCmd) {
				started = true
				continue
			}
			// If echo was disabled, start right away when real content appears
			if trimmed != "" && !strictPromptRe.MatchString(line) {
				started = true
			} else {
				continue
			}
		}
		out = append(out, line)
	}

	// Trim trailing empty lines and CLI prompt lines
	for len(out) > 0 {
		last := strings.TrimSpace(out[len(out)-1])
		if last == "" || strictPromptRe.MatchString(out[len(out)-1]) {
			out = out[:len(out)-1]
			continue
		}
		break
	}

	res := strings.Join(out, "\r\n")
	if res != "" {
		res += "\r\n"
	}
	return res
}

func extractPrompt(text string) string {
	lines := strings.Split(stripANSI(text), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if strictPromptRe.MatchString(line) {
			p := strings.TrimRight(line, " \t>#$")
			p = strings.Trim(p, "<>[]()")
			if p != "" {
				return p
			}
		}
	}
	return ""
}

// telnetConn strips basic Telnet IAC negotiation bytes.
type telnetConn struct {
	conn net.Conn
}

func (t *telnetConn) Read(p []byte) (int, error) {
	raw := make([]byte, len(p))
	n, err := t.conn.Read(raw)
	if n == 0 {
		return 0, err
	}
	out := p[:0]
	for i := 0; i < n; i++ {
		if raw[i] == 0xff && i+2 < n {
			cmd := raw[i+1]
			opt := raw[i+2]
			// Refuse WILL/DO negotiations cleanly
			if cmd == 0xfd { // DO -> WONT
				_, _ = t.conn.Write([]byte{0xff, 0xfc, opt})
			} else if cmd == 0xfb { // WILL -> DONT
				_, _ = t.conn.Write([]byte{0xff, 0xfe, opt})
			}
			i += 2
			continue
		}
		out = append(out, raw[i])
	}
	return len(out), err
}

func (t *telnetConn) Write(p []byte) (int, error) {
	return t.conn.Write(p)
}

func readUntilAny(r io.Reader, timeout time.Duration, tokens []string) (string, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		n, err := r.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			low := strings.ToLower(buf.String())
			for _, tok := range tokens {
				if strings.Contains(low, tok) {
					return buf.String(), nil
				}
			}
		}
		if err != nil {
			break
		}
	}
	return buf.String(), nil
}
