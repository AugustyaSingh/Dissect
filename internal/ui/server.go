package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"dissect/internal/engine"
	"dissect/internal/history"
	"dissect/internal/intel"
)

//go:embed static/*
var staticFS embed.FS

const (
	MaxUploadBytes = 256 << 20 // 256 MiB hard cap
	cookieName     = "dissect_token"
	tokenHeader    = "X-Dissect-Token"
	cspPolicy      = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

type Server struct {
	addr        string
	token       string
	version     string
	engineOpts  engine.Options
	historyPath string
	intelClient *intel.Client
	staticSub   fs.FS
	httpSrv     *http.Server
	mu          sync.RWMutex
	lastBytes   []byte
	lastName    string
}

func (s *Server) SetVersion(v string) {
	if v != "" {
		s.version = v
	}
}

func NewServer(addr, token string, opts engine.Options, historyPath string) (*Server, error) {
	if token == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("generate token: %w", err)
		}
		token = hex.EncodeToString(b[:])
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	return &Server{
		addr:        addr,
		token:       token,
		engineOpts:  opts,
		historyPath: historyPath,
		intelClient: intel.NewClient(),
		staticSub:   sub,
	}, nil
}

func (s *Server) Token() string { return s.token }
func (s *Server) Addr() string  { return s.addr }

func (s *Server) LaunchURL() string {
	return "http://" + s.addr + "/?token=" + s.token
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/style.css", s.handleStatic("style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", s.handleStatic("app.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/history", s.handleHistory)
	mux.HandleFunc("/api/intel", s.handleIntel)
	mux.HandleFunc("/api/hex", s.handleHex)
	mux.HandleFunc("/api/info", s.handleInfo)
	mux.HandleFunc("/api/quit", s.handleQuit)
	return s.securityMiddleware(mux)
}

func (s *Server) ListenAndServe() error {
	return s.ListenAndServeOptions(false)
}

func (s *Server) ListenAndServeOptions(openBrowser bool) error {
	host, _, err := net.SplitHostPort(s.addr)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("refusing to bind outside 127.0.0.1: %q", s.addr)
	}
	ln, err := net.Listen("tcp4", s.addr)
	if err != nil {
		// If the default port is already in use by an earlier instance, bind a free ephemeral port
		// instead of silently exiting (important for the no-console dissect-app.exe build).
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}
	// Update s.addr so Host/Origin checks match the actual listening port.
	s.addr = ln.Addr().String()
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.mu.Lock()
	s.httpSrv = srv
	s.mu.Unlock()
	launchURL := s.LaunchURL()
	fmt.Printf("dissect ui listening strictly on 127.0.0.1\n")
	fmt.Printf("open: %s\n", launchURL)
	if openBrowser {
		go openURL(launchURL)
	}
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func openURL(u string) {
	// Never pass untrusted URLs; u is strictly http://127.0.0.1:<port>/?token=<hex>.
	time.Sleep(150 * time.Millisecond)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		if appExe := findChromiumAppBrowser(); appExe != "" {
			cmd = exec.Command(appExe, "--app="+u, "--window-size=1280,820")
		} else {
			cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
		}
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if cmd.Start() == nil {
		// Reap child handle cleanly to avoid leaking process handles.
		go func() { _ = cmd.Wait() }()
	}
}

func findChromiumAppBrowser() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, p := range candidates {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strict security headers on every response.
		h := w.Header()
		h.Set("Content-Security-Policy", cspPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Frame-Options", "DENY")

		// 1. Defend against DNS rebinding: Host must match our exact 127.0.0.1:port address.
		if r.Host != s.addr {
			http.Error(w, "forbidden: invalid host", http.StatusForbidden)
			return
		}

		// 2. Defend against cross-site browser requests.
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "forbidden: cross-site request", http.StatusForbidden)
			return
		}

		// 3. Reject cross-origin POSTs.
		if r.Method == http.MethodPost {
			if orig := r.Header.Get("Origin"); orig != "" && orig != "http://"+s.addr {
				http.Error(w, "forbidden: cross-origin post", http.StatusForbidden)
				return
			}
		}

		// 4. Bootstrap cookie on GET /?token=<valid>, then redirect to strip token from URL bar.
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			if qTok := r.URL.Query().Get("token"); qTok != "" {
				if s.tokenMatches(qTok) {
					http.SetCookie(w, &http.Cookie{
						Name:     cookieName,
						Value:    s.token,
						Path:     "/",
						HttpOnly: true,
						SameSite: http.SameSiteStrictMode,
					})
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.Error(w, "forbidden: invalid token", http.StatusForbidden)
				return
			}
		}

		// 5. Require valid per-launch token via cookie or header on every request.
		if !s.isAuthorized(r) {
			http.Error(w, "forbidden: missing or invalid token", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAuthorized(r *http.Request) bool {
	if hdr := r.Header.Get(tokenHeader); hdr != "" && s.tokenMatches(hdr) {
		return true
	}
	if c, err := r.Cookie(cookieName); err == nil && s.tokenMatches(c.Value) {
		return true
	}
	return false
}

func (s *Server) tokenMatches(got string) bool {
	if len(got) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b, err := fs.ReadFile(s.staticSub, "index.html")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) handleStatic(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b, err := fs.ReadFile(s.staticSub, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(b)
	}
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > MaxUploadBytes+(1<<20) {
		http.Error(w, "file exceeds 256 MiB web UI limit (use CLI: dissect.exe scan <file>)", http.StatusRequestEntityTooLarge)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxUploadBytes+(1<<20))

	var (
		name string
		data []byte
		err  error
	)

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, "upload too large or malformed multipart body", http.StatusRequestEntityTooLarge)
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		f, hdr, fErr := r.FormFile("file")
		if fErr != nil {
			http.Error(w, "missing file field", http.StatusBadRequest)
			return
		}
		defer f.Close()
		name = filepath.Base(hdr.Filename)
		data, err = io.ReadAll(io.LimitReader(f, MaxUploadBytes+1))
	} else {
		name = filepath.Base(r.Header.Get("X-Filename"))
		if name == "" || name == "." {
			name = "sample.bin"
		}
		data, err = io.ReadAll(r.Body)
	}

	if err != nil {
		http.Error(w, "upload exceeds size limit or failed to read", http.StatusRequestEntityTooLarge)
		return
	}
	if int64(len(data)) > MaxUploadBytes {
		http.Error(w, "file exceeds 256 MiB web UI limit (use CLI: dissect.exe scan <file>)", http.StatusRequestEntityTooLarge)
		return
	}
	if len(data) == 0 {
		http.Error(w, "empty file", http.StatusBadRequest)
		return
	}

	rep := engine.ScanBytes(name, data, s.engineOpts)
	s.mu.Lock()
	s.lastBytes = data
	s.lastName = name
	s.mu.Unlock()
	if s.historyPath != "" {
		_ = history.Append(s.historyPath, history.FromReport(rep))
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(rep)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	entries, err := history.Load(s.historyPath)
	if err != nil {
		http.Error(w, "failed to load history", http.StatusInternalServerError)
		return
	}
	clusters := history.FindClusters(entries)
	payload := struct {
		Entries  []history.Entry   `json:"entries"`
		Clusters []history.Cluster `json:"clusters"`
	}{
		Entries:  entries,
		Clusters: clusters,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleIntel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	res, err := s.intelClient.Lookup(req.SHA256)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *Server) handleHex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	data := s.lastBytes
	name := s.lastName
	s.mu.RUnlock()
	if len(data) == 0 {
		http.Error(w, "no file loaded", http.StatusNotFound)
		return
	}

	rawOff := strings.TrimSpace(r.URL.Query().Get("offset"))
	var off uint64
	if rawOff != "" {
		base := 10
		trimmed := rawOff
		if strings.HasPrefix(strings.ToLower(rawOff), "0x") {
			base = 16
			trimmed = rawOff[2:]
		}
		v, err := strconv.ParseUint(trimmed, base, 64)
		if err != nil {
			http.Error(w, "invalid offset", http.StatusBadRequest)
			return
		}
		off = v
	}
	if off >= uint64(len(data)) {
		off = 0
	}

	length := 256
	if rawLen := r.URL.Query().Get("len"); rawLen != "" {
		if n, err := strconv.Atoi(rawLen); err == nil && n > 0 && n <= 1024 {
			length = n
		}
	}
	end := off + uint64(length)
	if end > uint64(len(data)) {
		end = uint64(len(data))
	}

	type hexLine struct {
		Offset string `json:"offset"`
		Hex    string `json:"hex"`
		ASCII  string `json:"ascii"`
	}
	var lines []hexLine
	for pos := off; pos < end; pos += 16 {
		rowEnd := pos + 16
		if rowEnd > end {
			rowEnd = end
		}
		chunk := data[pos:rowEnd]
		var hx strings.Builder
		var asc strings.Builder
		for i := 0; i < 16; i++ {
			if i == 8 {
				hx.WriteByte(' ')
			}
			if i < len(chunk) {
				fmt.Fprintf(&hx, "%02x ", chunk[i])
				c := chunk[i]
				if c >= 0x20 && c <= 0x7E {
					asc.WriteByte(c)
				} else {
					asc.WriteByte('.')
				}
			} else {
				hx.WriteString("   ")
			}
		}
		lines = append(lines, hexLine{
			Offset: fmt.Sprintf("0x%08x", pos),
			Hex:    strings.TrimRight(hx.String(), " "),
			ASCII:  asc.String(),
		})
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		File   string    `json:"file"`
		Total  int       `json:"total"`
		Offset uint64    `json:"offset"`
		Length int       `json:"length"`
		Lines  []hexLine `json:"lines"`
	}{
		File:   name,
		Total:  len(data),
		Offset: off,
		Length: int(end - off),
		Lines:  lines,
	})
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	v := s.version
	if v == "" {
		v = "dev"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		Version string `json:"version"`
	}{Version: v})
}

func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	s.lastBytes = nil
	s.lastName = ""
	srv := s.httpSrv
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"ok":true}`))
	if srv != nil {
		go func() {
			time.Sleep(100 * time.Millisecond)
			_ = srv.Close()
		}()
	}
}
