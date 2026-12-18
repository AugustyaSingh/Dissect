package model

import "time"

type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

type Verdict string

const (
	VerdictClean      Verdict = "CLEAN"
	VerdictLow        Verdict = "LOW"
	VerdictSuspicious Verdict = "SUSPICIOUS"
	VerdictHighRisk   Verdict = "HIGH RISK"
)

type Format string

const (
	FormatPE      Format = "PE"
	FormatELF     Format = "ELF"
	FormatOLE     Format = "OLE"
	FormatZIP     Format = "ZIP"
	FormatPDF     Format = "PDF"
	FormatLNK     Format = "LNK"
	FormatScript  Format = "SCRIPT"
	FormatUnknown Format = "UNKNOWN"
)

type Hashes struct {
	SHA256   string `json:"sha256"`
	SHA1     string `json:"sha1"`
	MD5      string `json:"md5"`
	Imphash  string `json:"imphash,omitempty"`
	RichHash string `json:"rich_hash,omitempty"`
}

type HeaderInfo struct {
	Format           Format    `json:"format"`
	Subtype          string    `json:"subtype,omitempty"`
	Machine          string    `json:"machine,omitempty"`
	Subsystem        string    `json:"subsystem,omitempty"`
	Architecture     string    `json:"architecture,omitempty"`
	EntryPointRVA    uint64    `json:"entry_point_rva"`
	EntryPointOffset uint64    `json:"entry_point_offset,omitempty"`
	EntryPointSec    string    `json:"entry_point_section,omitempty"`
	ImageBase        uint64    `json:"image_base,omitempty"`
	Timestamp        time.Time `json:"timestamp,omitempty"`
	TimestampRaw     uint32    `json:"timestamp_raw,omitempty"`
	PEOffset         uint32    `json:"pe_offset,omitempty"`
	SectionCount     int       `json:"section_count"`
	Characteristics  uint32    `json:"characteristics,omitempty"`
	DLLChars         uint16    `json:"dll_characteristics,omitempty"`
	HasASLR          bool      `json:"has_aslr,omitempty"`
	HasDEP           bool      `json:"has_dep,omitempty"`
	HasTLS           bool      `json:"has_tls,omitempty"`
	TLSCallbacks     int       `json:"tls_callbacks,omitempty"`
	OverlayOffset    uint64    `json:"overlay_offset,omitempty"`
	OverlaySize      uint64    `json:"overlay_size,omitempty"`
	HasSecurityDir   bool      `json:"has_security_dir,omitempty"`
	IsSigned         bool      `json:"is_signed,omitempty"` // true only when cryptographically verified
	SignerSubject    string    `json:"signer_subject,omitempty"`
	SignerIssuer     string    `json:"signer_issuer,omitempty"`
	SignerNotAfter   string    `json:"signer_not_after,omitempty"`
}

type Section struct {
	Name           string  `json:"name"`
	VirtualAddress uint64  `json:"virtual_address"`
	VirtualSize    uint64  `json:"virtual_size"`
	RawOffset      uint64  `json:"raw_offset"`
	RawSize        uint64  `json:"raw_size"`
	Flags          uint32  `json:"flags"`
	Permissions    string  `json:"permissions"`
	Readable       bool    `json:"readable"`
	Writable       bool    `json:"writable"`
	Executable     bool    `json:"executable"`
	Entropy        float64 `json:"entropy"`
	MaxWinEntropy  float64 `json:"max_window_entropy,omitempty"`
	MaxWinOffset   uint64  `json:"max_window_offset,omitempty"`
	SHA256         string  `json:"sha256,omitempty"`
	ContainsEntry  bool    `json:"contains_entry,omitempty"`
	Anomaly        string  `json:"anomaly,omitempty"`
}

type Import struct {
	Library string `json:"library"`
	Name    string `json:"name"`
	Ordinal uint16 `json:"ordinal,omitempty"`
	ByOrd   bool   `json:"by_ordinal,omitempty"`
	Hint    uint16 `json:"hint,omitempty"`
	IAT_RVA uint64 `json:"iat_rva,omitempty"`
}

type Export struct {
	Name    string `json:"name"`
	Ordinal uint32 `json:"ordinal"`
	RVA     uint64 `json:"rva"`
}

type DataDir struct {
	Name string `json:"name"`
	RVA  uint32 `json:"rva"`
	Size uint32 `json:"size"`
}

type StringMatch struct {
	Value    string `json:"value"`
	Encoding string `json:"encoding"` // ascii or utf16le
	Offset   uint64 `json:"offset"`
	Section  string `json:"section,omitempty"`
	Category string `json:"category,omitempty"` // url, ipv4, domain, path, regkey, base64, hex, cmd, crypto, ransom, tool, useragent
}

type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	Attack      string   `json:"attack,omitempty"`
	Severity    Severity `json:"severity"`
	Weight      int      `json:"weight"`
	Offset      string   `json:"offset,omitempty"`
	Section     string   `json:"section,omitempty"`
	Evidence    string   `json:"evidence"`
	Explanation string   `json:"explanation,omitempty"`
}

type Instruction struct {
	RVA        uint64 `json:"rva"`
	VA         uint64 `json:"va"`
	Offset     uint64 `json:"offset"`
	Bytes      string `json:"bytes"`
	Text       string `json:"text"`
	TargetRVA  uint64 `json:"target_rva,omitempty"`
	Annotation string `json:"annotation,omitempty"`
	IsError    bool   `json:"is_error,omitempty"`
}

type Function struct {
	StartRVA  uint64   `json:"start_rva"`
	EndRVA    uint64   `json:"end_rva,omitempty"`
	Size      uint64   `json:"size,omitempty"`
	Source    string   `json:"source"` // entry, call, export, pdata
	InsnCount int      `json:"insn_count,omitempty"`
	Calls     []uint64 `json:"calls,omitempty"`
	HasRet    bool     `json:"has_ret,omitempty"`
	Name      string   `json:"name,omitempty"`
}

type DisasmResult struct {
	Arch         string        `json:"arch"`
	StartRVA     uint64        `json:"start_rva"`
	StartVA      uint64        `json:"start_va"`
	StartOffset  uint64        `json:"start_offset"`
	Section      string        `json:"section,omitempty"`
	Instructions []Instruction `json:"instructions"`
	Functions    []Function    `json:"functions,omitempty"`
	PDataCount   int           `json:"pdata_count,omitempty"`
	DecodeErrors int           `json:"decode_errors,omitempty"`
	Patterns     []string      `json:"patterns,omitempty"`
}

type DecodedPayload struct {
	Kind    string `json:"kind"` // ps-encoded, from-base64
	Source  string `json:"source,omitempty"`
	Encoded string `json:"encoded"`
	Decoded string `json:"decoded"`
}

type ChildSummary struct {
	Path        string   `json:"path"`
	Format      Format   `json:"format"`
	Subtype     string   `json:"subtype,omitempty"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	Score       int      `json:"score"`
	Verdict     Verdict  `json:"verdict"`
	TopFindings []string `json:"top_findings,omitempty"`
}

type Report struct {
	File          string           `json:"file"`
	Size          int64            `json:"size"`
	Format        Format           `json:"format"`
	Magic         string           `json:"magic,omitempty"`
	Hashes        Hashes           `json:"hashes"`
	FileEntropy   float64          `json:"file_entropy"`
	Header        HeaderInfo       `json:"header"`
	Sections      []Section        `json:"sections,omitempty"`
	DataDirs      []DataDir        `json:"data_dirs,omitempty"`
	Imports       []Import         `json:"imports,omitempty"`
	Exports       []Export         `json:"exports,omitempty"`
	Strings       []StringMatch    `json:"strings,omitempty"`
	Packers       []string         `json:"packers,omitempty"`
	Runtimes      []string         `json:"runtimes,omitempty"`
	Findings      []Finding        `json:"findings,omitempty"`
	Decoded       []DecodedPayload `json:"decoded_payloads,omitempty"`
	Children      []ChildSummary   `json:"children,omitempty"`
	EntryDisasm   []Instruction    `json:"entry_disasm,omitempty"`
	FunctionCount int              `json:"function_count,omitempty"`
	PDataCount    int              `json:"pdata_count,omitempty"`
	Score         int              `json:"score"`
	Verdict       Verdict          `json:"verdict"`
	Errors        []string         `json:"errors,omitempty"`
}

func (r *Report) ImportCount() int {
	return len(r.Imports)
}

func (r *Report) SectionByOffset(off uint64) string {
	for _, s := range r.Sections {
		if s.RawSize > 0 && off >= s.RawOffset && off < s.RawOffset+s.RawSize {
			return s.Name
		}
	}
	return ""
}
