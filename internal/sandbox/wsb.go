package sandbox

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
)

// GenerateWSB creates a hardened, offline Windows Sandbox (.wsb) XML configuration
// mapping hostFolder read-only into an ephemeral Hyper-V VM. It never auto-executes
// the sample; it only opens Explorer to the mapped folder inside the disposable VM.
func GenerateWSB(hostFolder string) ([]byte, error) {
	if hostFolder == "" {
		return nil, fmt.Errorf("host folder is required")
	}
	abs, err := filepath.Abs(hostFolder)
	if err != nil {
		return nil, fmt.Errorf("resolve folder: %w", err)
	}

	var escFolder bytes.Buffer
	if err := xml.EscapeText(&escFolder, []byte(abs)); err != nil {
		return nil, err
	}

	wsb := fmt.Sprintf(`<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>%s</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\sample</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>explorer.exe C:\Users\WDAGUtilityAccount\Desktop\sample</Command>
  </LogonCommand>
</Configuration>
`, escFolder.String())
	return []byte(wsb), nil
}

// WriteWSBForFile writes an offline .wsb file targeting the sample's parent directory.
func WriteWSBForFile(samplePath, outPath string) (string, error) {
	absSample, err := filepath.Abs(samplePath)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(absSample); err != nil {
		return "", err
	}
	data, err := GenerateWSB(filepath.Dir(absSample))
	if err != nil {
		return "", err
	}
	if outPath == "" {
		outPath = filepath.Base(absSample) + ".wsb"
	}
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		return "", err
	}
	return outPath, nil
}
