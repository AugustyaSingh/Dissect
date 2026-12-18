package fingerprint

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"dissect/internal/model"
)

func ComputeHashes(data []byte) model.Hashes {
	s256 := sha256.Sum256(data)
	s1 := sha1.Sum(data)
	m := md5.Sum(data)
	return model.Hashes{
		SHA256:   hex.EncodeToString(s256[:]),
		SHA1:     hex.EncodeToString(s1[:]),
		MD5:      hex.EncodeToString(m[:]),
		RichHash: RichHeaderHash(data),
	}
}

// Imphash implements the standard Mandiant/pefile import hash (MD5 of normalized dll.func list).
func Imphash(imports []model.Import) string {
	if len(imports) == 0 {
		return ""
	}
	parts := make([]string, 0, len(imports))
	for _, imp := range imports {
		lib := strings.ToLower(imp.Library)
		for _, ext := range []string{".dll", ".sys", ".ocx"} {
			lib = strings.TrimSuffix(lib, ext)
		}
		fn := strings.ToLower(imp.Name)
		if imp.ByOrd {
			fn = "ord" + strings.TrimPrefix(fn, "#")
		}
		parts = append(parts, lib+"."+fn)
	}
	sum := md5.Sum([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])
}

// RichHeaderHash extracts and hashes the PE Rich header between 0x80 and PE offset if present.
func RichHeaderHash(data []byte) string {
	if len(data) < 0x100 {
		return ""
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if peOff <= 0x80 || peOff > len(data) {
		return ""
	}
	region := data[0x80:peOff]
	richIdx := bytes.Index(region, []byte("Rich"))
	if richIdx < 0 || richIdx+8 > len(region) {
		return ""
	}
	key := binary.LittleEndian.Uint32(region[richIdx+4 : richIdx+8])
	var dansTag [4]byte
	binary.LittleEndian.PutUint32(dansTag[:], 0x536E6144^key) // "DanS" ^ key
	dansIdx := bytes.Index(region[:richIdx], dansTag[:])
	if dansIdx < 0 {
		return ""
	}
	decrypted := make([]byte, richIdx-dansIdx)
	for i := 0; i+4 <= len(decrypted); i += 4 {
		v := binary.LittleEndian.Uint32(region[dansIdx+i:dansIdx+i+4]) ^ key
		binary.LittleEndian.PutUint32(decrypted[i:i+4], v)
	}
	sum := md5.Sum(decrypted)
	return hex.EncodeToString(sum[:])
}

type packerSig struct {
	name     string
	sections []string
	bytes    []byte
}

var packerSigs = []packerSig{
	{name: "UPX", sections: []string{"UPX0", "UPX1", ".upx0", ".upx1"}, bytes: []byte("UPX!")},
	{name: "ASPack", sections: []string{".aspack", ".adata"}},
	{name: "PECompact", sections: []string{"PEC2", ".pec1", ".pec2"}},
	{name: "VMProtect", sections: []string{".vmp0", ".vmp1"}},
	{name: "Themida", sections: []string{".themida", ".winlice"}},
	{name: "MPRESS", sections: []string{".MPRESS1", ".MPRESS2"}},
	{name: "FSG", sections: []string{"FSG!"}},
	{name: "PyInstaller", bytes: []byte("MEI\x0c\x0b\x0a\x0b\x0e")},
}

var runtimeSigs = []packerSig{
	{name: "Go", sections: []string{".gopclntab", ".go.buildinfo"}, bytes: []byte("Go buildinf:")},
	{name: ".NET", sections: []string{".cormeta"}, bytes: []byte("mscoree.dll")},
}

func DetectPackers(data []byte, rep *model.Report) []string {
	return matchSigs(data, rep, packerSigs)
}

func DetectRuntimes(data []byte, rep *model.Report) []string {
	return matchSigs(data, rep, runtimeSigs)
}

func matchSigs(data []byte, rep *model.Report, sigs []packerSig) []string {
	seen := make(map[string]bool)
	var found []string
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			found = append(found, name)
		}
	}

	for _, sig := range sigs {
		for _, sec := range rep.Sections {
			for _, want := range sig.sections {
				if strings.EqualFold(sec.Name, want) {
					add(sig.name)
				}
			}
		}
		if len(sig.bytes) > 0 && bytes.Contains(data, sig.bytes) {
			add(sig.name)
		}
	}
	return found
}
