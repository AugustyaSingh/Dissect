package history

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"dissect/internal/model"
)

type Entry struct {
	Timestamp     time.Time     `json:"timestamp"`
	File          string        `json:"file"`
	Format        model.Format  `json:"format"`
	Size          int64         `json:"size"`
	SHA256        string        `json:"sha256"`
	Imphash       string        `json:"imphash,omitempty"`
	RichHash      string        `json:"rich_hash,omitempty"`
	SectionHashes []string      `json:"section_hashes,omitempty"`
	Packers       []string      `json:"packers,omitempty"`
	Score         int           `json:"score"`
	Verdict       model.Verdict `json:"verdict"`
	FindingCount  int           `json:"finding_count"`
}

type Cluster struct {
	Kind    string  `json:"kind"` // "imphash" or "section_sha256"
	Key     string  `json:"key"`
	Entries []Entry `json:"entries"`
}

var mu sync.Mutex

func DefaultPath() string {
	if dir := os.Getenv("LOCALAPPDATA"); dir != "" {
		return filepath.Join(dir, "dissect", "history.jsonl")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "dissect-history.jsonl"
	}
	return filepath.Join(home, ".dissect", "history.jsonl")
}

func FromReport(rep *model.Report) Entry {
	var secHashes []string
	seen := make(map[string]bool)
	for _, s := range rep.Sections {
		if s.SHA256 != "" && s.RawSize >= 512 && !seen[s.SHA256] {
			seen[s.SHA256] = true
			secHashes = append(secHashes, s.SHA256)
		}
	}
	return Entry{
		Timestamp:     time.Now().UTC(),
		File:          rep.File,
		Format:        rep.Format,
		Size:          rep.Size,
		SHA256:        rep.Hashes.SHA256,
		Imphash:       rep.Hashes.Imphash,
		RichHash:      rep.Hashes.RichHash,
		SectionHashes: secHashes,
		Packers:       rep.Packers,
		Score:         rep.Score,
		Verdict:       rep.Verdict,
		FindingCount:  len(rep.Findings),
	}
}

func Append(path string, e Entry) error {
	if path == "" {
		path = DefaultPath()
	}
	mu.Lock()
	defer mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create history dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open history: %w", err)
	}
	defer f.Close()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	_, err = f.Write(line)
	return err
}

func Load(path string) ([]Entry, error) {
	if path == "" {
		path = DefaultPath()
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open history: %w", err)
	}
	defer f.Close()

	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			continue // skip corrupt line safely
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// FindClusters groups distinct samples (by SHA-256) that share an imphash or section SHA-256.
func FindClusters(entries []Entry) []Cluster {
	impMap := make(map[string][]Entry)
	impSeen := make(map[string]map[string]bool)
	secMap := make(map[string][]Entry)
	secSeen := make(map[string]map[string]bool)

	for _, e := range entries {
		if e.SHA256 == "" {
			continue
		}
		if e.Imphash != "" {
			if impSeen[e.Imphash] == nil {
				impSeen[e.Imphash] = make(map[string]bool)
			}
			if !impSeen[e.Imphash][e.SHA256] {
				impSeen[e.Imphash][e.SHA256] = true
				impMap[e.Imphash] = append(impMap[e.Imphash], e)
			}
		}
		for _, sh := range e.SectionHashes {
			if secSeen[sh] == nil {
				secSeen[sh] = make(map[string]bool)
			}
			if !secSeen[sh][e.SHA256] {
				secSeen[sh][e.SHA256] = true
				secMap[sh] = append(secMap[sh], e)
			}
		}
	}

	var clusters []Cluster
	for k, list := range impMap {
		if len(list) >= 2 {
			clusters = append(clusters, Cluster{Kind: "imphash", Key: k, Entries: list})
		}
	}
	for k, list := range secMap {
		if len(list) >= 2 {
			clusters = append(clusters, Cluster{Kind: "section_sha256", Key: k, Entries: list})
		}
	}
	sort.Slice(clusters, func(i, j int) bool {
		if clusters[i].Kind != clusters[j].Kind {
			return clusters[i].Kind < clusters[j].Kind
		}
		return len(clusters[i].Entries) > len(clusters[j].Entries)
	})
	return clusters
}
