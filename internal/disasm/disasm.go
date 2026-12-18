package disasm

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"
	"golang.org/x/arch/x86/x86asm"

	"dissect/internal/model"
)

const (
	DefaultMaxInsns     = 50
	DefaultMaxFuncs     = 256
	maxInsnsPerFunc     = 200
	maxBlocksPerFunc    = 64
	maxPDataEntries     = 20000
	maxByteSlicePerInsn = 15
)

type addrMaps struct {
	iat    map[uint64]string
	export map[uint64]string
}

func buildAddrMaps(rep *model.Report) addrMaps {
	m := addrMaps{
		iat:    make(map[uint64]string, len(rep.Imports)),
		export: make(map[uint64]string, len(rep.Exports)),
	}
	for _, imp := range rep.Imports {
		if imp.IAT_RVA != 0 {
			m.iat[imp.IAT_RVA] = imp.Library + "!" + imp.Name
		}
	}
	for _, exp := range rep.Exports {
		if exp.RVA != 0 && exp.Name != "" {
			m.export[exp.RVA] = exp.Name
		}
	}
	return m
}

func rvaToSectionAndOffset(rva uint64, secs []model.Section) (*model.Section, uint64, bool) {
	for i := range secs {
		s := &secs[i]
		span := s.VirtualSize
		if s.RawSize > span {
			span = s.RawSize
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+span {
			delta := rva - s.VirtualAddress
			if s.RawSize == 0 || delta >= s.RawSize {
				return s, 0, false
			}
			return s, s.RawOffset + delta, true
		}
	}
	return nil, 0, false
}

func isExecRVA(rva uint64, secs []model.Section) bool {
	s, _, ok := rvaToSectionAndOffset(rva, secs)
	return ok && s.Executable
}

func archMode(rep *model.Report) (string, int, bool) {
	switch strings.ToLower(rep.Header.Architecture) {
	case "x64", "amd64":
		return "x64", 64, true
	case "x86", "i386":
		return "x86", 32, true
	case "arm64":
		return "arm64", 64, true
	default:
		return rep.Header.Architecture, 0, false
	}
}

func DisassembleEntry(data []byte, rep *model.Report, maxInsns int) (*model.DisasmResult, error) {
	if rep.Header.EntryPointRVA == 0 {
		return nil, fmt.Errorf("binary has no entry point RVA")
	}
	return DisassembleAt(data, rep, rep.Header.EntryPointRVA, maxInsns)
}

func DisassembleAt(data []byte, rep *model.Report, startRVA uint64, maxInsns int) (*model.DisasmResult, error) {
	if maxInsns <= 0 {
		maxInsns = DefaultMaxInsns
	}
	if maxInsns > 500 {
		maxInsns = 500
	}
	arch, mode, ok := archMode(rep)
	if !ok {
		return nil, fmt.Errorf("unsupported architecture for disassembly: %q", rep.Header.Architecture)
	}
	sec, startOff, ok := rvaToSectionAndOffset(startRVA, rep.Sections)
	if !ok || startOff >= uint64(len(data)) {
		return nil, fmt.Errorf("RVA 0x%x is not mapped to file bytes", startRVA)
	}

	maps := buildAddrMaps(rep)
	base := rep.Header.ImageBase
	res := &model.DisasmResult{
		Arch:        arch,
		StartRVA:    startRVA,
		StartVA:     base + startRVA,
		StartOffset: startOff,
		Section:     sec.Name,
	}

	// Bound disassembly to the containing section's raw bytes.
	secEnd := sec.RawOffset + sec.RawSize
	if secEnd > uint64(len(data)) {
		secEnd = uint64(len(data))
	}

	curRVA := startRVA
	curOff := startOff
	for i := 0; i < maxInsns && curOff < secEnd; i++ {
		rem := data[curOff:secEnd]
		var insn model.Instruction
		if arch == "arm64" {
			if len(rem) < 4 {
				break
			}
			inst, err := arm64asm.Decode(rem[:4])
			if err != nil {
				insn = model.Instruction{
					RVA:     curRVA,
					VA:      base + curRVA,
					Offset:  curOff,
					Bytes:   hex.EncodeToString(rem[:4]),
					Text:    "db " + hex.EncodeToString(rem[:4]),
					IsError: true,
				}
				res.DecodeErrors++
			} else {
				text := arm64asm.GNUSyntax(inst)
				insn = model.Instruction{
					RVA:    curRVA,
					VA:     base + curRVA,
					Offset: curOff,
					Bytes:  hex.EncodeToString(rem[:4]),
					Text:   text,
				}
				if target, hasT := arm64RelTarget(inst, curRVA); hasT {
					insn.TargetRVA = target
					if name, found := maps.export[target]; found {
						insn.Annotation = name
					} else {
						insn.Annotation = fmt.Sprintf("0x%x", base+target)
					}
				}
			}
			res.Instructions = append(res.Instructions, insn)
			curRVA += 4
			curOff += 4
			continue
		}

		// x86 / x64
		inst, err := x86asm.Decode(rem, mode)
		if err != nil || inst.Len <= 0 {
			res.DecodeErrors++
			res.Instructions = append(res.Instructions, model.Instruction{
				RVA:     curRVA,
				VA:      base + curRVA,
				Offset:  curOff,
				Bytes:   fmt.Sprintf("%02x", rem[0]),
				Text:    fmt.Sprintf("db 0x%02x", rem[0]),
				IsError: true,
			})
			curRVA++
			curOff++
			continue
		}

		end := inst.Len
		if end > maxByteSlicePerInsn {
			end = maxByteSlicePerInsn
		}
		if end > len(rem) {
			end = len(rem)
		}

		nextRVA := curRVA + uint64(inst.Len)
		pc := base + curRVA
		text := x86asm.IntelSyntax(inst, pc, func(addr uint64) (string, uint64) {
			if addr >= base {
				r := addr - base
				if name, found := maps.export[r]; found {
					return name, addr
				}
			}
			return "", 0
		})

		targetRVA, ann := annotateX86(data, rep.Sections, inst, nextRVA, base, maps)
		res.Instructions = append(res.Instructions, model.Instruction{
			RVA:        curRVA,
			VA:         pc,
			Offset:     curOff,
			Bytes:      hex.EncodeToString(rem[:end]),
			Text:       text,
			TargetRVA:  targetRVA,
			Annotation: ann,
		})
		curRVA = nextRVA
		curOff += uint64(inst.Len)
	}

	return res, nil
}

func annotateX86(data []byte, secs []model.Section, inst x86asm.Inst, nextRVA, base uint64, maps addrMaps) (uint64, string) {
	// 1. Direct PC-relative call/jmp/jcc
	for _, arg := range inst.Args {
		if rel, ok := arg.(x86asm.Rel); ok {
			tRVA := uint64(int64(nextRVA) + int64(rel))
			if name, found := maps.export[tRVA]; found {
				return tRVA, name
			}
			if name, found := maps.iat[tRVA]; found {
				return tRVA, name
			}
			return tRVA, fmt.Sprintf("0x%x", base+tRVA)
		}
	}
	// 2. RIP-relative memory reference (x64 IAT call/jmp OR string xref like lea rcx, [rip + disp])
	for _, arg := range inst.Args {
		if mem, ok := arg.(x86asm.Mem); ok && mem.Base == x86asm.RIP {
			tRVA := uint64(int64(nextRVA) + mem.Disp)
			if name, found := maps.iat[tRVA]; found {
				return tRVA, name
			}
			if name, found := maps.export[tRVA]; found {
				return tRVA, name
			}
			if s := peekStringAtRVA(data, secs, tRVA); s != "" {
				return tRVA, `"` + s + `"`
			}
			return tRVA, ""
		}
	}
	return 0, ""
}

// peekStringAtRVA checks whether a mapped non-executable data RVA begins with a
// readable ASCII or UTF-16LE string and returns a truncated preview.
func peekStringAtRVA(data []byte, secs []model.Section, rva uint64) string {
	sec, off, ok := rvaToSectionAndOffset(rva, secs)
	if !ok || sec.Executable || off >= uint64(len(data)) {
		return ""
	}
	limit := off + 64
	if limit > uint64(len(data)) {
		limit = uint64(len(data))
	}
	// Try ASCII
	var ascii []byte
	for i := off; i < limit && data[i] != 0; i++ {
		if data[i] < 0x20 || data[i] > 0x7E {
			ascii = nil
			break
		}
		ascii = append(ascii, data[i])
	}
	if len(ascii) >= 4 {
		return string(ascii)
	}
	// Try UTF-16LE
	var utf16 []byte
	for i := off; i+1 < limit; i += 2 {
		c, z := data[i], data[i+1]
		if c == 0 && z == 0 {
			break
		}
		if z != 0 || c < 0x20 || c > 0x7E {
			utf16 = nil
			break
		}
		utf16 = append(utf16, c)
	}
	if len(utf16) >= 4 {
		return string(utf16)
	}
	return ""
}

func arm64RelTarget(inst arm64asm.Inst, curRVA uint64) (uint64, bool) {
	for _, arg := range inst.Args {
		if rel, ok := arg.(arm64asm.PCRel); ok {
			return uint64(int64(curRVA) + int64(rel)), true
		}
	}
	return 0, false
}

// DiscoverPData parses the PE x64 EXCEPTION (.pdata) directory for exact RUNTIME_FUNCTION entries.
func DiscoverPData(data []byte, rep *model.Report) []model.Function {
	if rep.Format != model.FormatPE || rep.Header.Subtype != "PE32+" {
		return nil
	}
	var excDir *model.DataDir
	for i := range rep.DataDirs {
		if rep.DataDirs[i].Name == "EXCEPTION" && rep.DataDirs[i].RVA != 0 && rep.DataDirs[i].Size >= 12 {
			excDir = &rep.DataDirs[i]
			break
		}
	}
	if excDir == nil {
		return nil
	}
	_, off, ok := rvaToSectionAndOffset(uint64(excDir.RVA), rep.Sections)
	if !ok {
		return nil
	}
	dataLen := uint64(len(data))
	count := uint64(excDir.Size) / 12
	if count > maxPDataEntries {
		count = maxPDataEntries
	}

	var out []model.Function
	for i := uint64(0); i < count; i++ {
		pos := off + i*12
		if pos > dataLen || 12 > dataLen-pos {
			break
		}
		begin := uint64(binary.LittleEndian.Uint32(data[pos : pos+4]))
		end := uint64(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		if begin == 0 || end <= begin {
			continue
		}
		out = append(out, model.Function{
			StartRVA: begin,
			EndRVA:   end,
			Size:     end - begin,
			Source:   "pdata",
		})
	}
	return out
}

// DiscoverFunctions performs bounded recursive-descent function discovery starting from
// the entry point and exports, following direct CALL targets inside executable sections.
// On PE x64 binaries it also merges exact .pdata RUNTIME_FUNCTION records.
func DiscoverFunctions(data []byte, rep *model.Report, maxFuncs int) ([]model.Function, int, error) {
	if maxFuncs <= 0 {
		maxFuncs = DefaultMaxFuncs
	}
	arch, mode, ok := archMode(rep)
	if !ok {
		return nil, 0, fmt.Errorf("unsupported architecture: %q", rep.Header.Architecture)
	}

	pdataFuncs := DiscoverPData(data, rep)
	pdataMap := make(map[uint64]model.Function, len(pdataFuncs))
	for _, pf := range pdataFuncs {
		pdataMap[pf.StartRVA] = pf
	}

	maps := buildAddrMaps(rep)
	seen := make(map[uint64]bool)
	var queue []uint64
	sources := make(map[uint64]string)

	enqueue := func(rva uint64, src string) {
		if rva == 0 || seen[rva] || !isExecRVA(rva, rep.Sections) {
			return
		}
		seen[rva] = true
		sources[rva] = src
		queue = append(queue, rva)
	}

	enqueue(rep.Header.EntryPointRVA, "entry")
	for _, exp := range rep.Exports {
		enqueue(exp.RVA, "export")
	}

	var discovered []model.Function
	for len(queue) > 0 && len(discovered) < maxFuncs {
		fnStart := queue[0]
		queue = queue[1:]

		var boundEnd uint64
		pf, hasPD := pdataMap[fnStart]
		if hasPD {
			boundEnd = pf.EndRVA
		}

		fn := traceFunction(data, rep.Sections, fnStart, boundEnd, pdataMap, arch, mode, maps, func(callee uint64) {
			if len(seen) < maxFuncs*4 {
				enqueue(callee, "call")
			}
		})
		fn.Source = sources[fnStart]
		if hasPD {
			fn.EndRVA = pf.EndRVA
			fn.Size = pf.Size
			fn.Source = fn.Source + "+pdata"
		}
		if name, hasExp := maps.export[fnStart]; hasExp {
			fn.Name = name
		}
		discovered = append(discovered, fn)
	}

	sort.Slice(discovered, func(i, j int) bool {
		return discovered[i].StartRVA < discovered[j].StartRVA
	})
	return discovered, len(pdataFuncs), nil
}

func traceFunction(data []byte, secs []model.Section, startRVA, boundEnd uint64, pdataStarts map[uint64]model.Function, arch string, mode int, maps addrMaps, onCall func(uint64)) model.Function {
	fn := model.Function{StartRVA: startRVA, EndRVA: startRVA}
	visited := make(map[uint64]bool)
	blocks := []uint64{startRVA}
	callSeen := make(map[uint64]bool)
	blockCount := 0

	inBounds := func(rva uint64) bool {
		if boundEnd == 0 {
			return true
		}
		return rva >= startRVA && rva < boundEnd
	}

	for len(blocks) > 0 && fn.InsnCount < maxInsnsPerFunc && blockCount < maxBlocksPerFunc {
		pc := blocks[0]
		blocks = blocks[1:]
		if !inBounds(pc) {
			continue
		}
		blockCount++

		sec, off, ok := rvaToSectionAndOffset(pc, secs)
		if !ok || !sec.Executable {
			continue
		}
		secEnd := sec.RawOffset + sec.RawSize
		if secEnd > uint64(len(data)) {
			secEnd = uint64(len(data))
		}

		curRVA := pc
		curOff := off
		for fn.InsnCount < maxInsnsPerFunc && curOff < secEnd && inBounds(curRVA) {
			if visited[curRVA] {
				break
			}
			visited[curRVA] = true
			rem := data[curOff:secEnd]

			if arch == "arm64" {
				if len(rem) < 4 {
					break
				}
				inst, err := arm64asm.Decode(rem[:4])
				if err != nil {
					break
				}
				fn.InsnCount++
				nextRVA := curRVA + 4
				if nextRVA > fn.EndRVA {
					fn.EndRVA = nextRVA
				}
				op := inst.Op.String()
				if op == "BL" {
					if t, ok := arm64RelTarget(inst, curRVA); ok && !callSeen[t] {
						callSeen[t] = true
						fn.Calls = append(fn.Calls, t)
						onCall(t)
					}
				} else if op == "RET" {
					fn.HasRet = true
					break
				} else if op == "B" {
					break
				}
				curRVA = nextRVA
				curOff += 4
				continue
			}

			inst, err := x86asm.Decode(rem, mode)
			if err != nil || inst.Len <= 0 {
				break
			}
			fn.InsnCount++
			nextRVA := curRVA + uint64(inst.Len)
			if nextRVA > fn.EndRVA {
				fn.EndRVA = nextRVA
			}

			switch inst.Op {
			case x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.UD2:
				if inst.Op == x86asm.RET || inst.Op == x86asm.LRET {
					fn.HasRet = true
				}
				goto nextBlock
			case x86asm.INT:
				// INT 3 (0xCC) is padding/breakpoint between functions.
				if imm, ok := inst.Args[0].(x86asm.Imm); ok && imm == 3 {
					goto nextBlock
				}
			case x86asm.CALL:
				if t, _ := annotateX86(data, secs, inst, nextRVA, 0, maps); t != 0 {
					if _, isIAT := maps.iat[t]; !isIAT && isExecRVA(t, secs) && !callSeen[t] {
						callSeen[t] = true
						fn.Calls = append(fn.Calls, t)
						onCall(t)
					}
				}
			case x86asm.JMP:
				if rel, ok := firstRel(inst); ok {
					t := uint64(int64(nextRVA) + int64(rel))
					if isExecRVA(t, secs) {
						_, isPDataStart := pdataStarts[t]
						// Treat jumps to a different .pdata function start or outside this function's
						// .pdata bounds as tail calls, not intra-function blocks.
						if (isPDataStart && t != startRVA) || (boundEnd != 0 && !inBounds(t)) {
							if !callSeen[t] {
								callSeen[t] = true
								fn.Calls = append(fn.Calls, t)
								onCall(t)
							}
						} else if absDiff(t, startRVA) < 0x4000 && !visited[t] {
							blocks = append(blocks, t)
						}
					}
				}
				goto nextBlock
			default:
				if isCondBranch(inst.Op) {
					if rel, ok := firstRel(inst); ok {
						t := uint64(int64(nextRVA) + int64(rel))
						if isExecRVA(t, secs) && inBounds(t) && absDiff(t, startRVA) < 0x4000 && !visited[t] {
							blocks = append(blocks, t)
						}
					}
				}
			}

			curRVA = nextRVA
			curOff += uint64(inst.Len)
		}
	nextBlock:
	}

	if fn.EndRVA > fn.StartRVA {
		fn.Size = fn.EndRVA - fn.StartRVA
	}
	return fn
}

func firstRel(inst x86asm.Inst) (x86asm.Rel, bool) {
	for _, a := range inst.Args {
		if r, ok := a.(x86asm.Rel); ok {
			return r, true
		}
	}
	return 0, false
}

func isCondBranch(op x86asm.Op) bool {
	switch op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JCXZ, x86asm.JECXZ, x86asm.JRCXZ,
		x86asm.JE, x86asm.JG, x86asm.JGE, x86asm.JL, x86asm.JLE, x86asm.JNE, x86asm.JNO,
		x86asm.JNP, x86asm.JNS, x86asm.JO, x86asm.JP, x86asm.JS, x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		return true
	}
	return false
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// AnalyzeEntryPatterns inspects entry-point instructions for suspicious low-level techniques
// and returns evidence-backed Findings.
func AnalyzeEntryPatterns(res *model.DisasmResult, rep *model.Report) []model.Finding {
	if res == nil || len(res.Instructions) == 0 {
		return nil
	}
	var findings []model.Finding
	addPattern := func(label string, f model.Finding) {
		res.Patterns = append(res.Patterns, label)
		findings = append(findings, f)
	}

	var hasXorMem, hasLoop bool
	for i, insn := range res.Instructions {
		up := strings.ToUpper(insn.Text)

		// Direct syscall / interrupt stub near EP
		if up == "SYSCALL" || up == "SYSENTER" || strings.HasPrefix(up, "INT 0X2E") || strings.HasPrefix(up, "INT 0X80") {
			addPattern("direct-syscall", model.Finding{
				ID:       "ep-direct-syscall",
				Title:    "Direct syscall instruction near entry point",
				Category: "evasion",
				Attack:   "T1106",
				Severity: model.SeverityHigh,
				Weight:   25,
				Offset:   fmt.Sprintf("0x%x", insn.Offset),
				Section:  res.Section,
				Evidence: fmt.Sprintf("%s at VA 0x%x", insn.Text, insn.VA),
			})
			break
		}

		// Classic x86 packer prologue
		if strings.HasPrefix(up, "PUSHAD") || strings.HasPrefix(up, "PUSHAL") || strings.HasPrefix(up, "PUSHFD") {
			addPattern("pushad-stub", model.Finding{
				ID:       "ep-pushad-stub",
				Title:    "Packer-style register save prologue at entry point",
				Category: "packing",
				Attack:   "T1027.002",
				Severity: model.SeverityMedium,
				Weight:   15,
				Offset:   fmt.Sprintf("0x%x", insn.Offset),
				Section:  res.Section,
				Evidence: fmt.Sprintf("%s at VA 0x%x (common in UPX/packer stubs)", insn.Text, insn.VA),
			})
			break
		}

		// Manual PEB access (GS:[0x60] on x64, FS:[0x30] on x86)
		if strings.Contains(up, "GS:[0X60]") || strings.Contains(up, "GS:0X60") ||
			strings.Contains(up, "FS:[0X30]") || strings.Contains(up, "FS:0X30") {
			addPattern("peb-access", model.Finding{
				ID:       "ep-peb-access",
				Title:    "Direct PEB access near entry point",
				Category: "evasion",
				Attack:   "T1622",
				Severity: model.SeverityMedium,
				Weight:   18,
				Offset:   fmt.Sprintf("0x%x", insn.Offset),
				Section:  res.Section,
				Evidence: fmt.Sprintf("%s at VA 0x%x (manual API resolution or anti-debug)", insn.Text, insn.VA),
			})
		}

		// Track self-decoding loop hints
		if strings.HasPrefix(up, "XOR ") && strings.Contains(up, "PTR [") {
			hasXorMem = true
		}
		if strings.HasPrefix(up, "LOOP") {
			hasLoop = true
		}

		// First instruction unconditional JMP to a different section (trampoline stub)
		if i == 0 && strings.HasPrefix(up, "JMP ") && insn.TargetRVA != 0 {
			if tgtSec, _, ok := rvaToSectionAndOffset(insn.TargetRVA, rep.Sections); ok && tgtSec.Name != res.Section {
				addPattern("cross-section-jmp", model.Finding{
					ID:       "ep-cross-section-jmp",
					Title:    "Entry point immediately jumps to another section",
					Category: "packing",
					Attack:   "T1027.002",
					Severity: model.SeverityMedium,
					Weight:   14,
					Offset:   fmt.Sprintf("0x%x", insn.Offset),
					Section:  res.Section,
					Evidence: fmt.Sprintf("JMP 0x%x lands in section %s", insn.TargetRVA, tgtSec.Name),
				})
			}
		}
	}

	if hasXorMem && hasLoop {
		addPattern("xor-loop", model.Finding{
			ID:       "ep-xor-mem-loop",
			Title:    "XOR memory loop near entry point",
			Category: "packing",
			Attack:   "T1027",
			Severity: model.SeverityMedium,
			Weight:   16,
			Offset:   fmt.Sprintf("0x%x", res.StartOffset),
			Section:  res.Section,
			Evidence: "XOR [mem] paired with LOOP in entry-point stub (possible decoder loop)",
		})
	}

	// High decode error rate in EP stream indicates junk/obfuscation or encrypted code
	if len(res.Instructions) >= 10 && float64(res.DecodeErrors)/float64(len(res.Instructions)) >= 0.30 {
		addPattern("high-decode-errors", model.Finding{
			ID:       "ep-high-decode-errors",
			Title:    "High undecodable instruction ratio at entry point",
			Category: "packing",
			Attack:   "T1027.002",
			Severity: model.SeverityMedium,
			Weight:   15,
			Offset:   fmt.Sprintf("0x%x", res.StartOffset),
			Section:  res.Section,
			Evidence: fmt.Sprintf("%d/%d instructions failed to decode at entry point", res.DecodeErrors, len(res.Instructions)),
		})
	}

	return findings
}
