package ui

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"dissect/internal/engine"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	histPath := filepath.Join(t.TempDir(), "history.jsonl")
	srv, err := NewServer("127.0.0.1:8765", "deadbeef01234567deadbeef01234567", engine.Options{}, histPath)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func TestSecurityControls(t *testing.T) {
	srv := newTestServer(t)
	h := srv.Handler()

	// 1. Refuse non-loopback bind
	bad, _ := NewServer("0.0.0.0:8765", "tok", engine.Options{}, "")
	if err := bad.ListenAndServe(); err == nil {
		t.Fatal("expected ListenAndServe to refuse 0.0.0.0")
	}

	// 2. Reject wrong Host header (DNS rebinding)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "evil.example.com:8765"
	req.Header.Set(tokenHeader, srv.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("wrong Host: got %d want 403", rec.Code)
	}

	// 3. Reject missing token
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("missing token: got %d want 403", rec.Code)
	}

	// 4. Reject invalid token
	req = httptest.NewRequest(http.MethodGet, "/?token=wrong", nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("invalid token: got %d want 403", rec.Code)
	}

	// 5. Reject cross-origin POST even with valid token
	req = httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader([]byte("test")))
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST: got %d want 403", rec.Code)
	}

	// 6. Reject Sec-Fetch-Site: cross-site
	req = httptest.NewRequest(http.MethodGet, "/api/history", nil)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site fetch: got %d want 403", rec.Code)
	}

	// 7. Valid token bootstrap sets HttpOnly SameSite=Strict cookie and redirects
	req = httptest.NewRequest(http.MethodGet, "/?token="+srv.Token(), nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("token bootstrap: got %d want 302", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", cookies)
	}

	// 8. Verify strict CSP and security headers on valid GET /
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = srv.Addr()
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized GET /: got %d want 200", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != cspPolicy {
		t.Errorf("CSP mismatch: got %q", csp)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}

	// 9. Valid scan POST works and records history
	req = httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader([]byte("plain test bytes")))
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	req.Header.Set("Origin", "http://"+srv.Addr())
	req.Header.Set("X-Filename", "../../evil.exe")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized scan POST: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "../../") {
		t.Errorf("filename path traversal not sanitized: %s", rec.Body.String())
	}

	// 10. Hex inspector endpoint requires auth and returns formatted hex/ASCII
	req = httptest.NewRequest(http.MethodGet, "/api/hex?offset=0x0&len=16", nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unauthenticated /api/hex: got %d want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/hex?offset=0x0&len=16", nil)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "plain test bytes") {
		t.Errorf("authorized /api/hex failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/hex?offset=notanumber", nil)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad /api/hex offset: got %d want 400", rec.Code)
	}

	// 11. Oversized Content-Length returns clean 413 instead of aborting socket
	req = httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader([]byte("x")))
	req.ContentLength = MaxUploadBytes + (2 << 20)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	req.Header.Set("Origin", "http://"+srv.Addr())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized upload: got %d want 413", rec.Code)
	}

	// 12. GET /api/info requires auth and returns configured version
	srv.SetVersion("v9.9.9-test")
	req = httptest.NewRequest(http.MethodGet, "/api/info", nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unauthenticated /api/info: got %d want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/info", nil)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v9.9.9-test") {
		t.Errorf("authorized /api/info failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 13. POST /api/quit requires auth and clears in-memory file bytes
	req = httptest.NewRequest(http.MethodPost, "/api/quit", nil)
	req.Host = srv.Addr()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unauthenticated /api/quit: got %d want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/quit", nil)
	req.Host = srv.Addr()
	req.Header.Set(tokenHeader, srv.Token())
	req.Header.Set("Origin", "http://"+srv.Addr())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("authorized /api/quit failed: code=%d", rec.Code)
	}
	srv.mu.RLock()
	if len(srv.lastBytes) != 0 {
		t.Errorf("expected lastBytes cleared on quit, got %d bytes", len(srv.lastBytes))
	}
	srv.mu.RUnlock()
}

func TestStaticAssetsNoXSSOrInlineCode(t *testing.T) {
	js, err := fs.ReadFile(staticFS, "static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(string(js), banned) {
			t.Errorf("app.js contains forbidden XSS sink %q", banned)
		}
	}

	html, err := fs.ReadFile(staticFS, "static/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	for _, banned := range []string{"onclick=", "onerror=", "onload=", "style=", "<style"} {
		if strings.Contains(strings.ToLower(string(html)), banned) {
			t.Errorf("index.html contains forbidden inline attribute/tag %q", banned)
		}
	}
}
