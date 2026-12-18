package intel

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLookupCachingAndNoKeyLeak(t *testing.T) {
	const testHash = "2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f"
	const secretKey = "super-secret-vt-key-do-not-leak"

	var vtHits atomic.Int32
	var mbHits atomic.Int32

	vtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vtHits.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("VT must use GET (hash-only), got %s", r.Method)
		}
		if r.Header.Get("x-apikey") != secretKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.HasSuffix(r.URL.Path, testHash) {
			t.Errorf("unexpected VT path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":2,"harmless":5,"undetected":50},"popular_threat_classification":{"suggested_threat_label":"trojan.test"},"first_submission_date":1700000000,"reputation":-5}}}`))
	}))
	defer vtSrv.Close()

	mbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mbHits.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("MB must use POST, got %s", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("query") != "get_info" || r.FormValue("hash") != testHash {
			t.Errorf("MB must only send get_info + hash, got %v", r.Form)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"query_status":"ok","data":[{"signature":"TestFam","file_type":"exe","first_seen":"2026-01-01","tags":["loader"]}]}`))
	}))
	defer mbSrv.Close()

	client := &Client{
		VTAPIKey:   secretKey,
		VTBaseURL:  vtSrv.URL + "/",
		MBURL:      mbSrv.URL,
		CachePath:  filepath.Join(t.TempDir(), "intel_cache.json"),
		CacheTTL:   DefaultCacheTTL,
		HTTPClient: vtSrv.Client(),
	}

	// 1. Live lookup
	res, err := client.Lookup(testHash)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Cached {
		t.Error("first lookup should not be cached")
	}
	if res.VirusTotal == nil || !res.VirusTotal.Found || res.VirusTotal.Malicious != 12 || res.VirusTotal.Total != 69 {
		t.Fatalf("unexpected VT result: %+v", res.VirusTotal)
	}
	if res.MalwareBazaar == nil || !res.MalwareBazaar.Found || res.MalwareBazaar.Signature != "TestFam" {
		t.Fatalf("unexpected MB result: %+v", res.MalwareBazaar)
	}

	// 2. Second lookup must hit cache
	res2, err := client.Lookup(testHash)
	if err != nil {
		t.Fatalf("second Lookup: %v", err)
	}
	if !res2.Cached {
		t.Error("second lookup should be served from cache")
	}
	if vtHits.Load() != 1 || mbHits.Load() != 1 {
		t.Errorf("expected 1 hit each due to cache, got vt=%d mb=%d", vtHits.Load(), mbHits.Load())
	}

	// 3. Invalid SHA-256 rejected
	if _, err := client.Lookup("not-a-hash"); err == nil {
		t.Error("expected error for invalid SHA-256")
	}

	// 4. Error response does not leak API key
	client.CachePath = ""
	client.VTAPIKey = secretKey + "-bad"
	resErr, err := client.Lookup(testHash)
	if err != nil {
		t.Fatalf("Lookup error case: %v", err)
	}
	if strings.Contains(resErr.VirusTotal.Error, secretKey) {
		t.Errorf("VT error leaked API key: %q", resErr.VirusTotal.Error)
	}
}
