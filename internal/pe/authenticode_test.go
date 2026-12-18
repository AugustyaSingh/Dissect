package pe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"os"
	"testing"
	"time"

	"dissect/internal/model"
)

func makeSyntheticWinCert(t *testing.T, cn, issuerCN string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: issuerCN},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	sd := pkcs7SignedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
		EncapContentInfo: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      der,
		},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	ci := pkcs7ContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	ciDER, err := asn1.Marshal(ci)
	if err != nil {
		t.Fatal(err)
	}

	winCert := make([]byte, 8+len(ciDER))
	binary.LittleEndian.PutUint32(winCert[0:4], uint32(len(winCert)))
	binary.LittleEndian.PutUint16(winCert[4:6], 0x0200)
	binary.LittleEndian.PutUint16(winCert[6:8], winCertTypePKCS7)
	copy(winCert[8:], ciDER)
	return winCert
}

func TestExtractSignerMetadata(t *testing.T) {
	blob := makeSyntheticWinCert(t, "Example Publisher", "Example Publisher")
	subj, iss, exp := extractSignerMetadata(blob, 0, uint64(len(blob)))
	if subj != "Example Publisher" {
		t.Errorf("subject got %q, want Example Publisher", subj)
	}
	if iss != "Example Publisher" {
		t.Errorf("issuer got %q, want Example Publisher", iss)
	}
	if exp != "2030-05-01" {
		t.Errorf("notAfter got %q, want 2030-05-01", exp)
	}

	// Truncated / garbage blobs must never panic and must return empty strings.
	for _, bad := range [][]byte{{}, {1, 2, 3}, make([]byte, 16)} {
		s, i, e := extractSignerMetadata(bad, 0, uint64(len(bad)))
		if s != "" || i != "" || e != "" {
			t.Errorf("expected empty metadata for bad blob, got %q %q %q", s, i, e)
		}
	}
}

func TestExtractSignerPrefersCodeSigningOverTimestamp(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(cn string, eku x509.ExtKeyUsage) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			Issuer:       pkix.Name{CommonName: cn + " CA"},
			NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC),
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	// Put Timestamp Responder FIRST to prove CodeSigning EKU still wins.
	tsDER := makeCert("Fake Timestamp Responder", x509.ExtKeyUsageTimeStamping)
	csDER := makeCert("Real Code Signer", x509.ExtKeyUsageCodeSigning)
	combined := append(append([]byte{}, tsDER...), csDER...)

	sd := pkcs7SignedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
		EncapContentInfo: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      combined,
		},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	ci := pkcs7ContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	}
	ciDER, err := asn1.Marshal(ci)
	if err != nil {
		t.Fatal(err)
	}
	winCert := make([]byte, 8+len(ciDER))
	binary.LittleEndian.PutUint32(winCert[0:4], uint32(len(winCert)))
	binary.LittleEndian.PutUint16(winCert[4:6], 0x0200)
	binary.LittleEndian.PutUint16(winCert[6:8], winCertTypePKCS7)
	copy(winCert[8:], ciDER)

	subj, _, _ := extractSignerMetadata(winCert, 0, uint64(len(winCert)))
	if subj != "Real Code Signer" {
		t.Fatalf("expected CodeSigning cert, got %q", subj)
	}
}

func TestExtractSignerMetadataRealBrowsers(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "Microsoft Corporation"},
		{`C:\Program Files\Google\Chrome\Application\chrome.exe`, "Google LLC"},
	}
	for _, tc := range cases {
		data, err := os.ReadFile(tc.path)
		if err != nil {
			t.Skipf("%s not available: %v", tc.path, err)
		}
		rep := &model.Report{}
		if err := Parse(data, rep); err != nil {
			t.Fatalf("Parse %s: %v", tc.path, err)
		}
		if rep.Header.SignerSubject != tc.want {
			t.Errorf("%s signer got %q, want %q", tc.path, rep.Header.SignerSubject, tc.want)
		}
		if rep.Header.IsSigned {
			t.Errorf("%s must keep IsSigned=false until cryptographic chain verification exists", tc.path)
		}
	}
}

func FuzzExtractSignerMetadata(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x10, 0, 0, 0, 0, 0x02, 0x02, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = extractSignerMetadata(data, 0, uint64(len(data)))
	})
}
