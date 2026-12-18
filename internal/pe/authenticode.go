package pe

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
)

const winCertTypePKCS7 = 0x0002

type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo asn1.RawValue
	Certificates     asn1.RawValue `asn1:"implicit,optional,tag:0"`
}

// extractSignerMetadata inspects a PE WIN_CERTIFICATE PKCS#7 blob and returns
// the leaf certificate's Common Name (subject), issuer CN, and expiry date.
// This is metadata extraction ONLY and does NOT cryptographically verify trust.
func extractSignerMetadata(data []byte, secOff, secSize uint64) (subject, issuer, notAfter string) {
	if secSize < 8 || secOff > uint64(len(data)) || secSize > uint64(len(data))-secOff {
		return "", "", ""
	}
	tbl := data[secOff : secOff+secSize]
	dwLen := uint64(binary.LittleEndian.Uint32(tbl[0:4]))
	certType := binary.LittleEndian.Uint16(tbl[6:8])
	// Cap PKCS#7 parse size to 2 MiB to prevent pathological ASN.1 blobs from stalling triage.
	const maxPKCS7Bytes = 2 << 20
	if certType != winCertTypePKCS7 || dwLen < 8 || dwLen > uint64(len(tbl)) || dwLen-8 > maxPKCS7Bytes {
		return "", "", ""
	}
	pkcs7Bytes := tbl[8:dwLen]

	var ci pkcs7ContentInfo
	if _, err := asn1.Unmarshal(pkcs7Bytes, &ci); err != nil {
		return "", "", ""
	}
	var sd pkcs7SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return "", "", ""
	}
	if len(sd.Certificates.Bytes) == 0 {
		return "", "", ""
	}

	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 {
		return "", "", ""
	}

	// Prefer the non-CA leaf certificate with CodeSigning EKU (avoids picking
	// the RFC 3161 Timestamp Responder cert, which often appears first).
	leaf := certs[0]
	foundCodeSign := false
	for _, c := range certs {
		if c.IsCA {
			continue
		}
		for _, eku := range c.ExtKeyUsage {
			if eku == x509.ExtKeyUsageCodeSigning {
				leaf = c
				foundCodeSign = true
				break
			}
		}
		if foundCodeSign {
			break
		}
	}
	if !foundCodeSign {
		for _, c := range certs {
			if !c.IsCA && !isTimestampCert(c) {
				leaf = c
				break
			}
		}
	}

	subject = leaf.Subject.CommonName
	if subject == "" && len(leaf.Subject.Organization) > 0 {
		subject = leaf.Subject.Organization[0]
	}
	issuer = leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if !leaf.NotAfter.IsZero() {
		notAfter = leaf.NotAfter.UTC().Format("2006-01-02")
	}
	return subject, issuer, notAfter
}

func isTimestampCert(c *x509.Certificate) bool {
	for _, eku := range c.ExtKeyUsage {
		if eku == x509.ExtKeyUsageTimeStamping {
			return true
		}
	}
	return false
}
