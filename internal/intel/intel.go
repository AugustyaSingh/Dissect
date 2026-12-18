package intel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const (
	DefaultCacheTTL = 24 * time.Hour
	maxRespBytes    = 1 << 20 // 1 MiB cap on external JSON responses
)

type VTResult struct {
	Found       bool   `json:"found"`
	Malicious   int    `json:"malicious"`
	Suspicious  int    `json:"suspicious"`
	Harmless    int    `json:"harmless"`
	Undetected  int    `json:"undetected"`
	Total       int    `json:"total"`
	Label       string `json:"label,omitempty"`
	FirstSeen   string `json:"first_seen,omitempty"`
	Reputation  int    `json:"reputation,omitempty"`
	Link        string `json:"link,omitempty"`
	Error       string `json:"error,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
}

type MBResult struct {
	Found     bool     `json:"found"`
	Signature string   `json:"signature,omitempty"`
	FileType  string   `json:"file_type,omitempty"`
	FirstSeen string   `json:"first_seen,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type LookupResult struct {
	SHA256        string    `json:"sha256"`
	CheckedAt     time.Time `json:"checked_at"`
	Cached        bool      `json:"cached,omitempty"`
	VirusTotal    *VTResult `json:"virustotal,omitempty"`
	MalwareBazaar *MBResult `json:"malware_bazaar,omitempty"`
}

type Client struct {
	VTAPIKey   string
	MBAuthKey  string
	VTBaseURL  string
	MBURL      string
	CachePath  string
	CacheTTL   time.Duration
	HTTPClient *http.Client
	mu         sync.Mutex
}

func DefaultCachePath() string {
	if dir := os.Getenv("LOCALAPPDATA"); dir != "" {
		return filepath.Join(dir, "dissect", "intel_cache.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "dissect-intel-cache.json"
	}
	return filepath.Join(home, ".dissect", "intel_cache.json")
}

func NewClient() *Client {
	return &Client{
		VTAPIKey:   strings.TrimSpace(os.Getenv("VT_API_KEY")),
		MBAuthKey:  strings.TrimSpace(os.Getenv("MB_AUTH_KEY")),
		VTBaseURL:  "https://www.virustotal.com/api/v3/files/",
		MBURL:      "https://mb-api.abuse.ch/api/v1/",
		CachePath:  DefaultCachePath(),
		CacheTTL:   DefaultCacheTTL,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func ValidateSHA256(s string) (string, error) {
	low := strings.ToLower(strings.TrimSpace(s))
	if !reSHA256.MatchString(low) {
		return "", fmt.Errorf("invalid SHA-256 hash")
	}
	return low, nil
}

// Lookup performs strictly hash-only lookups against VirusTotal v3 (if VT_API_KEY is set)
// and MalwareBazaar. Files are never uploaded. Results are cached locally.
func (c *Client) Lookup(sha256 string) (*LookupResult, error) {
	h, err := ValidateSHA256(sha256)
	if err != nil {
		return nil, err
	}
	if cached, ok := c.readCache(h); ok {
		cached.Cached = true
		return cached, nil
	}

	res := &LookupResult{
		SHA256:    h,
		CheckedAt: time.Now().UTC(),
	}
	if c.VTAPIKey != "" {
		res.VirusTotal = c.queryVT(h)
	} else {
		res.VirusTotal = &VTResult{
			Unavailable: true,
			Link:        "https://www.virustotal.com/gui/file/" + h,
			Error:       "VT_API_KEY not set (hash-only web link available)",
		}
	}
	res.MalwareBazaar = c.queryMB(h)

	c.writeCache(h, res)
	return res, nil
}

func (c *Client) queryVT(sha256 string) *VTResult {
	out := &VTResult{Link: "https://www.virustotal.com/gui/file/" + sha256}
	req, err := http.NewRequest(http.MethodGet, c.VTBaseURL+sha256, nil)
	if err != nil {
		out.Error = "failed to build request"
		return out
	}
	req.Header.Set("x-apikey", c.VTAPIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		// Never expose raw request errors that could echo headers/keys.
		out.Error = "VirusTotal request failed"
		return out
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return out
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		out.Error = "VirusTotal rejected API key"
		return out
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		out.Error = "VirusTotal rate limit reached"
		return out
	}
	if resp.StatusCode != http.StatusOK {
		out.Error = fmt.Sprintf("VirusTotal returned HTTP %d", resp.StatusCode)
		return out
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		out.Error = "failed to read VirusTotal response"
		return out
	}

	var doc struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
				PopularThreatClassification struct {
					SuggestedThreatLabel string `json:"suggested_threat_label"`
				} `json:"popular_threat_classification"`
				FirstSubmissionDate int64 `json:"first_submission_date"`
				Reputation          int   `json:"reputation"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		out.Error = "invalid VirusTotal JSON"
		return out
	}

	st := doc.Data.Attributes.LastAnalysisStats
	out.Found = true
	out.Malicious = st.Malicious
	out.Suspicious = st.Suspicious
	out.Harmless = st.Harmless
	out.Undetected = st.Undetected
	out.Total = st.Malicious + st.Suspicious + st.Harmless + st.Undetected
	out.Label = doc.Data.Attributes.PopularThreatClassification.SuggestedThreatLabel
	out.Reputation = doc.Data.Attributes.Reputation
	if doc.Data.Attributes.FirstSubmissionDate > 0 {
		out.FirstSeen = time.Unix(doc.Data.Attributes.FirstSubmissionDate, 0).UTC().Format("2006-01-02")
	}
	return out
}

func (c *Client) queryMB(sha256 string) *MBResult {
	out := &MBResult{}
	form := url.Values{}
	form.Set("query", "get_info")
	form.Set("hash", sha256)

	req, err := http.NewRequest(http.MethodPost, c.MBURL, strings.NewReader(form.Encode()))
	if err != nil {
		out.Error = "failed to build request"
		return out
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.MBAuthKey != "" {
		req.Header.Set("Auth-Key", c.MBAuthKey)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		out.Error = "MalwareBazaar request failed"
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		out.Error = fmt.Sprintf("MalwareBazaar returned HTTP %d", resp.StatusCode)
		return out
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		out.Error = "failed to read MalwareBazaar response"
		return out
	}

	var doc struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			Signature string   `json:"signature"`
			FileType  string   `json:"file_type"`
			FirstSeen string   `json:"first_seen"`
			Tags      []string `json:"tags"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		out.Error = "invalid MalwareBazaar JSON"
		return out
	}
	if doc.QueryStatus != "ok" || len(doc.Data) == 0 {
		return out
	}
	d := doc.Data[0]
	out.Found = true
	out.Signature = d.Signature
	out.FileType = d.FileType
	out.FirstSeen = d.FirstSeen
	out.Tags = d.Tags
	return out
}

func (c *Client) readCache(sha256 string) (*LookupResult, bool) {
	if c.CachePath == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := os.ReadFile(c.CachePath)
	if err != nil {
		return nil, false
	}
	var m map[string]*LookupResult
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, false
	}
	entry, ok := m[sha256]
	if !ok || entry == nil {
		return nil, false
	}
	if time.Since(entry.CheckedAt) > c.CacheTTL {
		return nil, false
	}
	return entry, true
}

func (c *Client) writeCache(sha256 string, res *LookupResult) {
	if c.CachePath == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m := make(map[string]*LookupResult)
	if b, err := os.ReadFile(c.CachePath); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	m[sha256] = res
	if err := os.MkdirAll(filepath.Dir(c.CachePath), 0700); err != nil {
		return
	}
	if out, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = os.WriteFile(c.CachePath, out, 0600)
	}
}
