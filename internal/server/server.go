package server

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"switchbackup/internal/detector"
	"switchbackup/internal/inventory"
	"switchbackup/internal/sshbackup"
	"switchbackup/internal/storage"
	"switchbackup/internal/vault"
	"switchbackup/internal/webbackup"
	"switchbackup/internal/webcapture"
)

//go:embed web/index.html
var webFS embed.FS

// SwitchStatus represents the workflow state of a switch entry.
type SwitchStatus string

const (
	StatusIdle          SwitchStatus = "idle"
	StatusDetecting     SwitchStatus = "detecting"
	StatusBackingUp     SwitchStatus = "backing_up"
	StatusNeedsCapture  SwitchStatus = "needs_capture"
	StatusCapturing     SwitchStatus = "capturing"
	StatusSuccess       SwitchStatus = "success"
	StatusError         SwitchStatus = "error"
)

// SwitchItem holds non-secret metadata for a switch row.
type SwitchItem struct {
	ID          string       `json:"id"`
	IP          string       `json:"ip"`
	Username    string       `json:"username"`
	HasPassword bool         `json:"hasPassword"`
	HasEnable   bool         `json:"hasEnable"`
	VendorID    string       `json:"vendorId"`
	VendorLabel string       `json:"vendorLabel"`
	Protocol    string       `json:"protocol"`
	WebScheme   string       `json:"webScheme"`
	WebPort     int          `json:"webPort"`
	SSHPort     int          `json:"sshPort"`
	TelnetPort  int          `json:"telnetPort"`
	SwitchName  string       `json:"switchName"`
	Status      SwitchStatus `json:"status"`
	Message     string       `json:"message"`
	SavedPath   string       `json:"savedPath"`
	SavedFile   string       `json:"savedFile"`
	CaptureURL  string       `json:"captureUrl"`
	UpdatedAt   string       `json:"updatedAt"`
}

type sseEvent struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type logEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// App coordinates the vault, switch list, SSE clients, backups, and shutdown.
type App struct {
	vault      *vault.Vault
	token      string
	backupDir  string
	onShutdown func()

	mu         sync.RWMutex
	switches   []*SwitchItem
	byID       map[string]*SwitchItem
	captures   map[string]*webcapture.Session
	clients    map[chan sseEvent]struct{}
	logs       []logEntry
	seq        uint64
	busyAll    atomic.Bool
	everSeenUI atomic.Bool
	exitTimer  *time.Timer
	shutting   atomic.Bool
	indexHTML  []byte
}

// New initializes the App with an in-memory vault and a random 256-bit session token.
func New(v *vault.Vault, onShutdown func()) (*App, error) {
	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	dir, err := storage.EnsureBackupDir()
	if err != nil {
		// Fall back cleanly if Downloads folder is temporarily unavailable
		dir, _ = storage.BackupDir()
	}

	rawHTML, err := fs.ReadFile(webFS, "web/index.html")
	if err != nil {
		return nil, err
	}

	return &App{
		vault:      v,
		token:      hex.EncodeToString(tokBytes),
		backupDir:  dir,
		onShutdown: onShutdown,
		byID:       make(map[string]*SwitchItem),
		captures:   make(map[string]*webcapture.Session),
		clients:    make(map[chan sseEvent]struct{}),
		indexHTML:  rawHTML,
	}, nil
}

// Token returns the session authentication token.
func (a *App) Token() string {
	return a.token
}

// Handler returns the HTTP handler for the local API and embedded UI.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleIndex)
	mux.HandleFunc("/api/events", a.withAuth(a.handleEvents))
	mux.HandleFunc("/api/info", a.withAuth(a.handleInfo))
	mux.HandleFunc("/api/open-folder", a.withAuth(a.handleOpenFolder))
	mux.HandleFunc("/api/switches", a.withAuth(a.handleSwitches))
	mux.HandleFunc("/api/switches/bulk", a.withAuth(a.handleSwitchesBulk))
	mux.HandleFunc("/api/switches/", a.withAuth(a.handleSwitchByID))
	mux.HandleFunc("/api/backup/all", a.withAuth(a.handleBackupAll))
	mux.HandleFunc("/api/backup/", a.withAuth(a.handleBackupOne))
	mux.HandleFunc("/api/inventory", a.withAuth(a.handleInventory))
	mux.HandleFunc("/api/capture/", a.withAuth(a.handleCapture))
	mux.HandleFunc("/api/closing", a.withAuth(a.handleClosing))
	mux.HandleFunc("/api/shutdown", a.withAuth(a.handleShutdown))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

func (a *App) checkToken(r *http.Request) bool {
	tok := r.Header.Get("X-Session-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	if len(tok) != len(a.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(a.token)) == 1
}

func (a *App) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.checkToken(r) {
			http.Error(w, "Yetkisiz erişim", http.StatusForbidden)
			return
		}
		// Reject cross-origin requests as defense-in-depth against CSRF / DNS rebinding
		if origin := r.Header.Get("Origin"); origin != "" {
			if !strings.HasPrefix(origin, "http://127.0.0.1:") && !strings.HasPrefix(origin, "http://localhost:") {
				http.Error(w, "Geçersiz kaynak (Origin)", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !a.checkToken(r) {
		http.Error(w, "Geçersiz oturum anahtarı", http.StatusForbidden)
		return
	}
	// Inject session token into the HTML template in memory only
	rendered := strings.ReplaceAll(string(a.indexHTML), "__SESSION_TOKEN__", a.token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(rendered))
}

// EverConnected reports whether the UI has connected at least once via SSE.
func (a *App) EverConnected() bool {
	return a.everSeenUI.Load()
}

func (a *App) scheduleFastExit(delay time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.shutting.Load() {
		return
	}
	if a.exitTimer != nil {
		a.exitTimer.Stop()
	}
	a.exitTimer = time.AfterFunc(delay, func() {
		a.mu.RLock()
		hasClients := len(a.clients) > 0
		a.mu.RUnlock()
		if !hasClients {
			a.triggerShutdown()
		}
	})
}

func (a *App) handleClosing(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
	a.scheduleFastExit(800 * time.Millisecond)
}

func (a *App) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming desteklenmiyor", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan sseEvent, 64)
	a.mu.Lock()
	a.clients[ch] = struct{}{}
	a.everSeenUI.Store(true)
	if a.exitTimer != nil {
		a.exitTimer.Stop()
		a.exitTimer = nil
	}
	snapshot := a.snapshotSwitchesLocked()
	logs := append([]logEntry(nil), a.logs...)
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		delete(a.clients, ch)
		remaining := len(a.clients)
		a.mu.Unlock()
		if remaining == 0 && a.everSeenUI.Load() && !a.shutting.Load() {
			a.scheduleFastExit(800 * time.Millisecond)
		}
	}()

	writeSSE := func(ev sseEvent) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	_ = writeSSE(sseEvent{Type: "init", Data: map[string]any{
		"switches":  snapshot,
		"logs":      logs,
		"backupDir": a.backupDir,
	}})

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			if err := writeSSE(ev); err != nil {
				return
			}
		case <-heartbeat.C:
			if _, err := fmt.Fprintf(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (a *App) broadcast(evType string, data any) {
	ev := sseEvent{Type: evType, Data: data}
	a.mu.RLock()
	for ch := range a.clients {
		select {
		case ch <- ev:
		default:
		}
	}
	a.mu.RUnlock()
}

func (a *App) addLog(level, msg string) {
	entry := logEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
	a.mu.Lock()
	a.logs = append(a.logs, entry)
	if len(a.logs) > 300 {
		a.logs = a.logs[len(a.logs)-300:]
	}
	a.mu.Unlock()
	a.broadcast("log", entry)
}

func (a *App) snapshotSwitchesLocked() []SwitchItem {
	out := make([]SwitchItem, 0, len(a.switches))
	for _, s := range a.switches {
		out = append(out, *s)
	}
	return out
}

func (a *App) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backupDir": a.backupDir,
		"busy":      a.busyAll.Load(),
	})
}

func (a *App) handleOpenFolder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	dir, err := storage.EnsureBackupDir()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.backupDir = dir
	if err := OpenFolder(dir); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": dir})
}

type addSwitchReq struct {
	IP             string `json:"ip"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	EnablePassword string `json:"enablePassword"`
}

func (a *App) nextID() string {
	a.mu.Lock()
	a.seq++
	id := fmt.Sprintf("sw-%d", a.seq)
	a.mu.Unlock()
	return id
}

func (a *App) handleSwitches(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.mu.RLock()
		list := a.snapshotSwitchesLocked()
		a.mu.RUnlock()
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var req addSwitchReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Geçersiz istek"})
			return
		}
		ip := strings.TrimSpace(req.IP)
		if ip == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "IP adresi boş olamaz"})
			return
		}
		item, err := a.createSwitch(ip, strings.TrimSpace(req.Username), req.Password, req.EnablePassword)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.addLog("info", fmt.Sprintf("Switch eklendi: %s (kimlik bilgileri RAM'de şifrelendi)", item.IP))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) createSwitch(ip, username, password, enablePassword string) (*SwitchItem, error) {
	id := a.nextID()
	creds := vault.Credentials{
		Username:       username,
		Password:       password,
		EnablePassword: enablePassword,
	}
	if err := a.vault.Store(id, creds); err != nil {
		return nil, err
	}
	item := &SwitchItem{
		ID:          id,
		IP:          ip,
		Username:    username,
		HasPassword: password != "",
		HasEnable:   enablePassword != "",
		Status:      StatusIdle,
		Message:     "Yedekleme bekliyor",
		UpdatedAt:   time.Now().Format("15:04:05"),
	}
	a.mu.Lock()
	a.switches = append(a.switches, item)
	a.byID[id] = item
	a.mu.Unlock()
	a.broadcast("switch_added", item)
	return item, nil
}

type bulkAddReq struct {
	IPs            string `json:"ips"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	EnablePassword string `json:"enablePassword"`
}

func (a *App) handleSwitchesBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req bulkAddReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Geçersiz istek"})
		return
	}

	ips := parseIPList(req.IPs)
	if len(ips) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Geçerli IP bulunamadı"})
		return
	}

	var created []*SwitchItem
	for _, ip := range ips {
		item, err := a.createSwitch(ip, strings.TrimSpace(req.Username), req.Password, req.EnablePassword)
		if err != nil {
			continue
		}
		created = append(created, item)
	}
	a.addLog("info", fmt.Sprintf("Toplu ekleme tamamlandı: %d switch eklendi (şifreler RAM'de şifrelendi)", len(created)))
	writeJSON(w, http.StatusCreated, created)
}

// parseIPList supports newline/comma/space-separated IPs and last-octet ranges like 192.168.1.10-20.
func parseIPList(raw string) []string {
	repl := strings.NewReplacer(",", "\n", ";", "\n", "\t", "\n")
	lines := strings.Split(repl.Replace(raw), "\n")
	var out []string
	seen := make(map[string]bool)
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Check last-octet range format: 192.168.1.10-20
		if strings.Contains(line, "-") && !strings.Contains(line, ":") {
			parts := strings.SplitN(line, "-", 2)
			startStr := strings.TrimSpace(parts[0])
			endStr := strings.TrimSpace(parts[1])
			startIP := net.ParseIP(startStr).To4()
			if startIP != nil {
				if endOctet, err := strconv.Atoi(endStr); err == nil && endOctet >= int(startIP[3]) && endOctet <= 254 {
					for i := int(startIP[3]); i <= endOctet; i++ {
						add(fmt.Sprintf("%d.%d.%d.%d", startIP[0], startIP[1], startIP[2], i))
					}
					continue
				}
			}
		}
		add(line)
	}
	return out
}

type updateSwitchReq struct {
	IP             string  `json:"ip"`
	Username       string  `json:"username"`
	Password       *string `json:"password"`
	EnablePassword *string `json:"enablePassword"`
}

func (a *App) handleSwitchByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/switches/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	if id == "" {
		http.NotFound(w, r)
		return
	}

	// POST /api/switches/{id}/duplicate
	if len(parts) == 2 && parts[1] == "duplicate" {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		a.mu.RLock()
		src, ok := a.byID[id]
		if !ok {
			a.mu.RUnlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Switch bulunamadı"})
			return
		}
		srcIP := src.IP
		srcUser := src.Username
		srcHasPass := src.HasPassword
		srcHasEnable := src.HasEnable
		a.mu.RUnlock()

		newID := a.nextID()
		if err := a.vault.Clone(id, newID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		dup := &SwitchItem{
			ID:          newID,
			IP:          srcIP,
			Username:    srcUser,
			HasPassword: srcHasPass,
			HasEnable:   srcHasEnable,
			Status:      StatusIdle,
			Message:     "Çoğaltıldı — yeni IP girip yedekleyin",
			UpdatedAt:   time.Now().Format("15:04:05"),
		}
		a.mu.Lock()
		// Insert right after source row for convenient editing
		idx := len(a.switches)
		for i, s := range a.switches {
			if s.ID == id {
				idx = i + 1
				break
			}
		}
		a.switches = append(a.switches, nil)
		copy(a.switches[idx+1:], a.switches[idx:])
		a.switches[idx] = dup
		a.byID[newID] = dup
		a.mu.Unlock()

		a.broadcast("switch_added_after", map[string]any{"afterId": id, "item": dup})
		a.addLog("info", fmt.Sprintf("Satır çoğaltıldı (%s) — şifre RAM içinde yeniden şifrelenerek kopyalandı", srcIP))
		writeJSON(w, http.StatusCreated, dup)
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req updateSwitchReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Geçersiz istek"})
			return
		}
		a.mu.Lock()
		item, ok := a.byID[id]
		if !ok {
			a.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Switch bulunamadı"})
			return
		}
		if ip := strings.TrimSpace(req.IP); ip != "" && ip != item.IP {
			item.IP = ip
			// Reset detection if IP changed
			item.VendorID = ""
			item.VendorLabel = ""
			item.Protocol = ""
			item.SwitchName = ""
			item.Status = StatusIdle
			item.Message = "IP güncellendi, yedekleme bekliyor"
			item.SavedPath = ""
			item.SavedFile = ""
		}
		user := strings.TrimSpace(req.Username)
		item.Username = user
		item.UpdatedAt = time.Now().Format("15:04:05")
		a.mu.Unlock()

		updatePass := req.Password != nil && *req.Password != ""
		updateEnable := req.EnablePassword != nil && *req.EnablePassword != ""
		passVal, enableVal := "", ""
		if updatePass {
			passVal = *req.Password
		}
		if updateEnable {
			enableVal = *req.EnablePassword
		}
		if err := a.vault.Update(id, user, passVal, enableVal, updatePass, updateEnable); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		a.mu.Lock()
		item.HasPassword = a.vault.HasPassword(id)
		item.HasEnable = a.vault.HasEnablePassword(id)
		snap := *item
		a.mu.Unlock()
		a.broadcast("switch_updated", snap)
		writeJSON(w, http.StatusOK, snap)

	case http.MethodDelete:
		a.stopCapture(id)
		a.vault.Delete(id)
		a.mu.Lock()
		delete(a.byID, id)
		for i, s := range a.switches {
			if s.ID == id {
				a.switches = append(a.switches[:i], a.switches[i+1:]...)
				break
			}
		}
		a.mu.Unlock()
		a.broadcast("switch_deleted", map[string]string{"id": id})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) updateItem(id string, fn func(s *SwitchItem)) {
	a.mu.Lock()
	item, ok := a.byID[id]
	if !ok {
		a.mu.Unlock()
		return
	}
	fn(item)
	item.UpdatedAt = time.Now().Format("15:04:05")
	snap := *item
	a.mu.Unlock()
	a.broadcast("switch_updated", snap)
}

func (a *App) handleBackupOne(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/backup/")
	a.mu.RLock()
	_, ok := a.byID[id]
	a.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Switch bulunamadı"})
		return
	}
	go a.runBackupForSwitch(id)
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

func (a *App) handleBackupAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.busyAll.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Toplu yedekleme zaten çalışıyor"})
		return
	}

	a.mu.RLock()
	ids := make([]string, 0, len(a.switches))
	for _, s := range a.switches {
		ids = append(ids, s.ID)
	}
	a.mu.RUnlock()

	if len(ids) == 0 {
		a.busyAll.Store(false)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Listede switch yok"})
		return
	}

	go func() {
		defer a.busyAll.Store(false)
		a.broadcast("batch_state", map[string]any{"busy": true, "total": len(ids)})
		a.addLog("info", fmt.Sprintf("Toplu yedekleme başladı (%d switch)", len(ids)))

		const maxWorkers = 2
		sem := make(chan struct{}, maxWorkers)
		var wg sync.WaitGroup
		for i, id := range ids {
			if i > 0 {
				time.Sleep(250 * time.Millisecond) // Stagger dispatches to avoid IPS/rate-limit triggers
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(swID string) {
				defer wg.Done()
				defer func() { <-sem }()
				a.runBackupForSwitch(swID)
			}(id)
		}
		wg.Wait()

		a.broadcast("batch_state", map[string]any{"busy": false, "total": len(ids)})
		a.addLog("info", "Toplu yedekleme tamamlandı")
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "count": len(ids)})
}

func (a *App) runBackupForSwitch(id string) {
	a.mu.RLock()
	item, ok := a.byID[id]
	if !ok {
		a.mu.RUnlock()
		return
	}
	targetIP := item.IP
	a.mu.RUnlock()

	a.updateItem(id, func(s *SwitchItem) {
		s.Status = StatusDetecting
		s.Message = "Protokol ve marka/model taranıyor..."
		s.CaptureURL = ""
	})
	a.addLog("info", fmt.Sprintf("[%s] Protokol ve marka/model tespiti yapılıyor...", targetIP))

	det := detector.Detect(targetIP)

	a.updateItem(id, func(s *SwitchItem) {
		s.VendorID = det.VendorID
		s.VendorLabel = det.VendorLabel
		s.Protocol = string(det.Preferred)
		s.WebScheme = det.WebScheme
		s.WebPort = det.WebPort
		s.SSHPort = det.SSHPort
		s.TelnetPort = det.TelnetPort
	})

	if !det.SSHOpen && !det.HTTPSOpen && !det.HTTPOpen && !det.TelnetOpen {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusError
			s.Message = "Cihaza ulaşılamadı (22/443/80/23 kapalı)"
		})
		a.addLog("error", fmt.Sprintf("[%s] Erişilemiyor — tüm yönetim portları kapalı", targetIP))
		return
	}

	creds, wipe, err := a.vault.Decrypt(id)
	if err != nil {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusError
			s.Message = "Şifre kasasından okunamadı"
		})
		return
	}
	defer wipe()

	var lastErr string
	sshAuthFailed := false

	// Katman 2A: SSH first
	if det.SSHOpen {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusBackingUp
			s.Protocol = "ssh"
			s.Message = fmt.Sprintf("SSH ile yedek alınıyor (%s)...", det.VendorLabel)
		})
		res, err := sshbackup.BackupSSH(det.Host, det.SSHPort, creds.Username, creds.Password, creds.EnablePassword, det.VendorID)
		if err == nil {
			a.finishSuccess(id, res.Hostname, res.VendorID, res.VendorLabel, "ssh", res.Extension, res.Data)
			return
		}
		lastErr = err.Error()
		lowErr := strings.ToLower(lastErr)
		var restrictedErr *sshbackup.RestrictedCLIError
		if errors.As(err, &restrictedErr) {
			// HPE V1910 / 1910 / 1920 restricted SSH menu -> hand off cleanly to Web / Web Capture
			det.VendorID = restrictedErr.VendorID
			det.VendorLabel = restrictedErr.VendorLabel
			a.updateItem(id, func(s *SwitchItem) {
				s.VendorID = restrictedErr.VendorID
				s.VendorLabel = restrictedErr.VendorLabel
				if restrictedErr.Hostname != "" {
					s.SwitchName = restrictedErr.Hostname
				}
			})
			a.addLog("warn", fmt.Sprintf("[%s] %s — Web arayüzüne geçiliyor", targetIP, restrictedErr.Error()))
			if !det.HTTPSOpen && !det.HTTPOpen {
				webDet := detector.DetectWeb(targetIP)
				if webDet.HTTPSOpen || webDet.HTTPOpen {
					det.HTTPSOpen = webDet.HTTPSOpen
					det.HTTPSPort = webDet.HTTPSPort
					det.HTTPOpen = webDet.HTTPOpen
					det.HTTPPort = webDet.HTTPPort
					det.WebScheme = webDet.WebScheme
					det.WebPort = webDet.WebPort
					a.updateItem(id, func(s *SwitchItem) {
						s.WebScheme = det.WebScheme
						s.WebPort = det.WebPort
					})
				}
			}
		} else if strings.Contains(lowErr, "unable to authenticate") || strings.Contains(lowErr, "authentication failed") {
			sshAuthFailed = true
			lastErr = "SSH girişi reddedildi: kullanıcı adı veya şifre hatalı (veya SSH yetkisi yok)"
			a.addLog("error", fmt.Sprintf("[%s] %s", targetIP, lastErr))
		} else {
			a.addLog("warn", fmt.Sprintf("[%s] SSH yedeği başarısız (%s)", targetIP, err.Error()))
			// Only probe web lazily for known web-managed switches (HPE 1910/1920/1920S, Aruba Instant On, etc.)
			// Never misclassify a Huawei/Cisco CLI switch as a web-only switch just because HTTPS 443 is open.
			if !det.HTTPSOpen && !det.HTTPOpen {
				webDet := detector.DetectWeb(targetIP)
				if isWebManagedVendor(webDet.VendorID) {
					det.HTTPSOpen = webDet.HTTPSOpen
					det.HTTPSPort = webDet.HTTPSPort
					det.HTTPOpen = webDet.HTTPOpen
					det.HTTPPort = webDet.HTTPPort
					det.WebScheme = webDet.WebScheme
					det.WebPort = webDet.WebPort
					det.VendorID = webDet.VendorID
					det.VendorLabel = webDet.VendorLabel
					a.updateItem(id, func(s *SwitchItem) {
						s.WebScheme = det.WebScheme
						s.WebPort = det.WebPort
						s.VendorID = det.VendorID
						s.VendorLabel = det.VendorLabel
					})
				}
			}
		}
	}

	if sshAuthFailed {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusError
			s.Message = lastErr
		})
		return
	}

	// Katman 1: Automated HTTP/HTTPS web profiles (HPE 1920/1920S, Aruba Instant On 1930, etc.)
	if det.HTTPSOpen || det.HTTPOpen {
		scheme := det.WebScheme
		port := det.WebPort
		if scheme == "" {
			if det.HTTPSOpen {
				scheme, port = "https", det.HTTPSPort
			} else {
				scheme, port = "http", det.HTTPPort
			}
		}
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusBackingUp
			s.Protocol = scheme
			s.Message = fmt.Sprintf("Web API/HTTP deneniyor (%s)...", det.VendorLabel)
		})
		res, err := webbackup.Backup(scheme, det.Host, port, creds.Username, creds.Password, det.VendorID)
		if err == nil {
			a.finishSuccess(id, res.Hostname, res.VendorID, res.VendorLabel, scheme, res.Extension, res.Data)
			return
		}
		if !errors.Is(err, webbackup.ErrNeedsWebCapture) {
			lastErr = err.Error()
		} else if err.Error() != webbackup.ErrNeedsWebCapture.Error() {
			a.addLog("warn", fmt.Sprintf("[%s] %s", targetIP, err.Error()))
		}
	}

	// Katman 2B: Telnet fallback (only if SSH didn't succeed)
	if det.TelnetOpen {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusBackingUp
			s.Protocol = "telnet"
			s.Message = "Telnet ile yedek alınıyor..."
		})
		res, err := sshbackup.BackupTelnet(det.Host, det.TelnetPort, creds.Username, creds.Password, creds.EnablePassword, det.VendorID)
		if err == nil {
			a.finishSuccess(id, res.Hostname, res.VendorID, res.VendorLabel, "telnet", res.Extension, res.Data)
			return
		}
		if lastErr == "" {
			lastErr = err.Error()
		}
	}

	// Katman 3 (Seçenek A): Transition web switches smoothly to interactive Web Capture
	if det.HTTPSOpen || det.HTTPOpen {
		msg := "Otomatik web yedek alınamadı — 'Web Yakalayıcı' ile tek tıkla indirin"
		if lastErr != "" {
			msg = fmt.Sprintf("%s — (veya Web Yakalayıcı kullanın)", lastErr)
		} else if det.VendorLabel != "" {
			msg = fmt.Sprintf("%s: Web Yakalayıcı hazır — Export dediğinizde otomatik kaydedilecek", det.VendorLabel)
		}
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusNeedsCapture
			s.Message = msg
		})
		a.addLog("warn", fmt.Sprintf("[%s] %s", targetIP, msg))
		return
	}

	if lastErr == "" {
		lastErr = "Yedek alınamadı"
	}
	a.updateItem(id, func(s *SwitchItem) {
		s.Status = StatusError
		s.Message = lastErr
	})
	a.addLog("error", fmt.Sprintf("[%s] Hata: %s", targetIP, lastErr))
}

func isWebManagedVendor(vendorID string) bool {
	switch vendorID {
	case "hpe-1910", "hpe-1920", "hpe-1920s", "aruba-instanton-1930", "aruba-instanton", "cisco-sg", "tplink", "zyxel", "dlink":
		return true
	}
	return false
}

func (a *App) finishSuccess(id, hostname, vendorID, vendorLabel, proto, ext string, data []byte) {
	savedPath, err := storage.SaveBackup(hostname, ext, data, time.Now())
	if err != nil {
		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusError
			s.Message = err.Error()
		})
		a.addLog("error", fmt.Sprintf("[%s] Dosya kaydedilemedi: %v", hostname, err))
		return
	}
	a.backupDir = filepath.Dir(savedPath)
	fileName := filepath.Base(savedPath)
	a.updateItem(id, func(s *SwitchItem) {
		s.Status = StatusSuccess
		s.SwitchName = hostname
		if vendorID != "" {
			s.VendorID = vendorID
		}
		if vendorLabel != "" {
			s.VendorLabel = vendorLabel
		}
		s.Protocol = proto
		s.SavedPath = savedPath
		s.SavedFile = fileName
		s.CaptureURL = ""
		s.Message = fmt.Sprintf("Kaydedildi (%d bayt)", len(data))
	})
	a.addLog("success", fmt.Sprintf("[%s] Yedek alındı (%s / %s) → %s", hostname, vendorLabel, strings.ToUpper(proto), fileName))
}

func (a *App) handleCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/capture/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	id, action := parts[0], parts[1]

	switch action {
	case "start":
		a.mu.RLock()
		item, ok := a.byID[id]
		if !ok {
			a.mu.RUnlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Switch bulunamadı"})
			return
		}
		ip := item.IP
		scheme := item.WebScheme
		port := item.WebPort
		fallback := item.SwitchName
		a.mu.RUnlock()

		host, customPort := detector.ParseHostPort(ip)
		if scheme == "" {
			det := detector.Detect(ip)
			scheme = det.WebScheme
			port = det.WebPort
		}
		if scheme == "" {
			scheme = "https"
			if customPort > 0 {
				port = customPort
			} else {
				port = 443
			}
		}
		if fallback == "" {
			fallback = host
		}

		a.stopCapture(id)

		autofillUser, autofillPass := "", ""
		if creds, wipe, err := a.vault.Decrypt(id); err == nil {
			autofillUser = creds.Username
			autofillPass = creds.Password
			wipe()
		}

		sess, err := webcapture.Start(id, scheme, host, port, fallback, a.backupDir, autofillUser, autofillPass,
			func(info webcapture.CapturedInfo) {
				a.mu.Lock()
				delete(a.captures, id)
				a.mu.Unlock()
				fileName := filepath.Base(info.SavedPath)
				a.updateItem(id, func(s *SwitchItem) {
					s.Status = StatusSuccess
					s.SwitchName = info.SwitchName
					s.SavedPath = info.SavedPath
					s.SavedFile = fileName
					s.CaptureURL = ""
					s.Message = fmt.Sprintf("Web Yakalayıcı ile kaydedildi (%d bayt)", info.SizeBytes)
				})
				a.addLog("success", fmt.Sprintf("[%s] Web Yakalayıcı yedeği kaydetti → %s", info.SwitchName, fileName))
			},
			func(err error) {
				a.addLog("error", fmt.Sprintf("[%s] Web Yakalayıcı hatası: %v", ip, err))
			},
		)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		a.mu.Lock()
		a.captures[id] = sess
		a.mu.Unlock()

		a.updateItem(id, func(s *SwitchItem) {
			s.Status = StatusCapturing
			s.CaptureURL = sess.LocalURL
			s.Message = "Tarayıcı açıldı — kullanıcı/şifre otomatik doldurulur, Login'e basıp Export/Backup alın..."
		})
		a.addLog("info", fmt.Sprintf("[%s] Katman 3 Web Yakalayıcı başlatıldı (RAM izole oturum)", ip))

		// Launch isolated private browser window pointing to local ephemeral proxy
		go OpenIsolatedBrowser(sess.LocalURL, false)

		writeJSON(w, http.StatusOK, map[string]string{"url": sess.LocalURL})

	case "stop":
		a.stopCapture(id)
		a.updateItem(id, func(s *SwitchItem) {
			if s.Status == StatusCapturing {
				s.Status = StatusNeedsCapture
				s.CaptureURL = ""
				s.Message = "Yakalayıcı durduruldu"
			}
		})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		http.NotFound(w, r)
	}
}

func (a *App) stopCapture(id string) {
	a.mu.Lock()
	sess, ok := a.captures[id]
	if ok {
		delete(a.captures, id)
	}
	a.mu.Unlock()
	if ok && sess != nil {
		sess.Stop()
	}
}

func (a *App) stopAllCaptures() {
	a.mu.Lock()
	list := make([]*webcapture.Session, 0, len(a.captures))
	for id, sess := range a.captures {
		list = append(list, sess)
		delete(a.captures, id)
	}
	a.mu.Unlock()
	for _, sess := range list {
		sess.Stop()
	}
}

func (a *App) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	a.mu.RLock()
	items := a.snapshotSwitchesLocked()
	a.mu.RUnlock()

	if len(items) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Listede switch yok"})
		return
	}

	a.addLog("info", fmt.Sprintf("Envanter dokümanı toplanıyor (%d switch)...", len(items)))

	rows := make([]inventory.Row, len(items))
	const maxWorkers = 2
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup

	for idx, it := range items {
		if idx > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, item SwitchItem) {
			defer wg.Done()
			defer func() { <-sem }()

			creds, wipe, err := a.vault.Decrypt(item.ID)
			if err != nil {
				rows[i] = inventory.Row{
					SwitchID: item.ID,
					Hostname: item.SwitchName,
					IP:       item.IP,
					Username: item.Username,
					Error:    "Şifre kasasından okunamadı",
				}
				return
			}
			defer wipe()

			rows[i] = inventory.Collect(inventory.Input{
				SwitchID:       item.ID,
				IP:             item.IP,
				Username:       creds.Username,
				Password:       creds.Password,
				EnablePassword: creds.EnablePassword,
				VendorID:       item.VendorID,
				VendorLabel:    item.VendorLabel,
				Protocol:       item.Protocol,
				WebScheme:      item.WebScheme,
				WebPort:        item.WebPort,
				SSHPort:        item.SSHPort,
				SwitchName:     item.SwitchName,
				SavedPath:      item.SavedPath,
			})
		}(idx, it)
	}
	wg.Wait()

	a.addLog("success", fmt.Sprintf("Envanter dokümanı hazır (%d switch) — Excel'e kopyalayabilirsiniz", len(rows)))
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

func (a *App) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	go func() {
		time.Sleep(150 * time.Millisecond)
		a.triggerShutdown()
	}()
}

func (a *App) triggerShutdown() {
	if !a.shutting.CompareAndSwap(false, true) {
		return
	}
	a.stopAllCaptures()
	a.vault.Destroy()
	if a.onShutdown != nil {
		a.onShutdown()
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
