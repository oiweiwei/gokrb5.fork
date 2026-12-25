// Package pkinit implements RFC 4556 PKINIT types and methods: https://tools.ietf.org/html/rfc4556,
// the CMS SignedData subset PKINIT signs with, MODP Diffie-Hellman and octetstring2key,
// and the PKU2U types (draft-zhu-pku2u) Windows uses.
package pkinit

import (
	"crypto/sha1"
	"crypto/subtle"
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/oiweiwei/gokrb5.fork/v9/krberror"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

// PKINIT object identifiers: https://tools.ietf.org/html/rfc4556#appendix-A
var (
	OIDPKInitAuthData     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1}
	OIDPKInitDHKeyData    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2}
	OIDPKInitRKeyData     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 3}
	OIDPKInitKPClientAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4}
	OIDPKInitKPKdc        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	OIDPKInitSAN          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}
)

// AlgorithmIdentifier implements RFC 5280 AlgorithmIdentifier with the gofork asn1 types
// (crypto/x509/pkix uses encoding/asn1 and cannot be nested in these structs).
type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// SubjectPublicKeyInfo implements RFC 5280 SubjectPublicKeyInfo.
type SubjectPublicKeyInfo struct {
	Algorithm AlgorithmIdentifier
	PublicKey asn1.BitString
}

// PAPKASReq implements RFC 4556 PA-PK-AS-REQ: https://tools.ietf.org/html/rfc4556#section-3.2.1
type PAPKASReq struct {
	SignedAuthPack    []byte                        `asn1:"tag:0"`
	TrustedCertifiers []ExternalPrincipalIdentifier `asn1:"optional,explicit,tag:1"`
	KDCPkID           []byte                        `asn1:"optional,tag:2"`
}

// ExternalPrincipalIdentifier implements RFC 4556 ExternalPrincipalIdentifier: https://tools.ietf.org/html/rfc4556#section-3.2.1
type ExternalPrincipalIdentifier struct {
	SubjectName           []byte `asn1:"optional,tag:0"`
	IssuerAndSerialNumber []byte `asn1:"optional,tag:1"`
	SubjectKeyIdentifier  []byte `asn1:"optional,tag:2"`
}

// AuthPack implements RFC 4556 AuthPack: https://tools.ietf.org/html/rfc4556#section-3.2.1
type AuthPack struct {
	PKAuthenticator   PKAuthenticator       `asn1:"explicit,tag:0"`
	ClientPublicValue SubjectPublicKeyInfo  `asn1:"optional,explicit,tag:1"`
	SupportedCMSTypes []AlgorithmIdentifier `asn1:"optional,explicit,tag:2"`
	ClientDHNonce     []byte                `asn1:"optional,explicit,tag:3"`
}

// PKAuthenticator implements RFC 4556 PKAuthenticator: https://tools.ietf.org/html/rfc4556#section-3.2.1
type PKAuthenticator struct {
	Cusec      int       `asn1:"explicit,tag:0"`
	CTime      time.Time `asn1:"generalized,explicit,tag:1"`
	Nonce      int64     `asn1:"explicit,tag:2"`
	PAChecksum []byte    `asn1:"optional,explicit,tag:3"`
}

// TDTrustedCertifiers implements RFC 4556 TD-TRUSTED-CERTIFIERS.
type TDTrustedCertifiers []ExternalPrincipalIdentifier

// TDInvalidCertificates implements RFC 4556 TD-INVALID-CERTIFICATES.
type TDInvalidCertificates []ExternalPrincipalIdentifier

// ADInitialVerifiedCAs implements RFC 4556 AD-INITIAL-VERIFIED-CAS.
type ADInitialVerifiedCAs []ExternalPrincipalIdentifier

// TDDHParameters implements RFC 4556 TD-DH-PARAMETERS (decreasing preference).
type TDDHParameters []AlgorithmIdentifier

// KRB5PrincipalName implements RFC 4556 KRB5PrincipalName: https://tools.ietf.org/html/rfc4556#section-3.2.2
type KRB5PrincipalName struct {
	Realm         string              `asn1:"generalstring,explicit,tag:0"`
	PrincipalName types.PrincipalName `asn1:"explicit,tag:1"`
}

// PAPKASRep implements the RFC 4556 PA-PK-AS-REP CHOICE: https://tools.ietf.org/html/rfc4556#section-3.2.3
// Exactly one of DHInfo (dhInfo [0]) and EncKeyPack (encKeyPack [1] IMPLICIT) is set; a non-nil
// EncKeyPack selects encKeyPack.
type PAPKASRep struct {
	DHInfo     DHRepInfo
	EncKeyPack []byte
}

// DHRepInfo implements RFC 4556 DHRepInfo.
type DHRepInfo struct {
	DHSignedData  []byte `asn1:"tag:0"`
	ServerDHNonce []byte `asn1:"optional,explicit,tag:1"`
}

// KDCDHKeyInfo implements RFC 4556 KDCDHKeyInfo.
type KDCDHKeyInfo struct {
	SubjectPublicKey asn1.BitString `asn1:"explicit,tag:0"`
	Nonce            int64          `asn1:"explicit,tag:1"`
	DHKeyExpiration  time.Time      `asn1:"generalized,optional,explicit,tag:2"`
}

// ReplyKeyPack implements RFC 4556 ReplyKeyPack: https://tools.ietf.org/html/rfc4556#section-3.2.3.2
type ReplyKeyPack struct {
	ReplyKey   types.EncryptionKey `asn1:"explicit,tag:0"`
	ASChecksum types.Checksum      `asn1:"explicit,tag:1"`
}

// Unmarshal bytes b into the PAPKASReq struct.
func (a *PAPKASReq) Unmarshal(b []byte) error {
	if _, err := asn1.Unmarshal(b, a); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "PA-PK-AS-REQ unmarshal error")
	}
	return nil
}

// Marshal the PAPKASReq struct.
func (a *PAPKASReq) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-PK-AS-REQ")
	}
	return b, nil
}

// Unmarshal bytes b into the AuthPack struct.
func (a *AuthPack) Unmarshal(b []byte) error {
	if _, err := asn1.Unmarshal(b, a); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "AuthPack unmarshal error")
	}
	return nil
}

// Marshal the AuthPack struct.
func (a *AuthPack) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling AuthPack")
	}
	return b, nil
}

// NewPKAuthenticator returns a PKAuthenticator for time t (truncated to the second, the
// microseconds in Cusec) with the paChecksum over the DER KDC-REQ-BODY reqBody.
func NewPKAuthenticator(t time.Time, nonce int64, reqBody []byte) PKAuthenticator {
	t = t.UTC()
	return PKAuthenticator{
		Cusec:      t.Nanosecond() / int(time.Microsecond),
		CTime:      t.Truncate(time.Second),
		Nonce:      nonce,
		PAChecksum: PAChecksum(reqBody),
	}
}

// PAChecksum returns the SHA-1 paChecksum over the DER KDC-REQ-BODY. Pass the body bytes
// as received: a re-marshaled body need not be byte-identical.
func PAChecksum(reqBody []byte) []byte {
	h := sha1.Sum(reqBody)
	return h[:]
}

// VerifyChecksum reports whether the paChecksum is present and matches reqBody.
func (a *PKAuthenticator) VerifyChecksum(reqBody []byte) bool {
	return len(a.PAChecksum) == sha1.Size && subtle.ConstantTimeCompare(a.PAChecksum, PAChecksum(reqBody)) == 1
}

// Unmarshal bytes b into the PAPKASRep CHOICE.
func (a *PAPKASRep) Unmarshal(b []byte) error {
	if len(b) == 0 {
		return krberror.NewErrorf(krberror.EncodingError, "PA-PK-AS-REP unmarshal error: empty")
	}
	var err error
	switch b[0] {
	case 0xa0:
		*a = PAPKASRep{}
		_, err = asn1.UnmarshalWithParams(b, &a.DHInfo, "explicit,tag:0")
	case 0x81:
		*a = PAPKASRep{}
		_, err = asn1.UnmarshalWithParams(b, &a.EncKeyPack, "tag:1")
		if err == nil && a.EncKeyPack == nil {
			a.EncKeyPack = []byte{}
		}
	default:
		err = fmt.Errorf("unknown CHOICE tag 0x%02x", b[0])
	}
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "PA-PK-AS-REP unmarshal error")
	}
	return nil
}

// Marshal the PAPKASRep CHOICE.
func (a *PAPKASRep) Marshal() ([]byte, error) {
	rv := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: a.EncKeyPack}
	if a.EncKeyPack == nil {
		inner, err := asn1.Marshal(a.DHInfo)
		if err != nil {
			return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-PK-AS-REP")
		}
		rv = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
	}
	b, err := asn1.Marshal(rv)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-PK-AS-REP")
	}
	return b, nil
}

// Unmarshal bytes b into the KDCDHKeyInfo struct.
func (a *KDCDHKeyInfo) Unmarshal(b []byte) error {
	if _, err := asn1.Unmarshal(b, a); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "KDCDHKeyInfo unmarshal error")
	}
	return nil
}

// Marshal the KDCDHKeyInfo struct.
func (a *KDCDHKeyInfo) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling KDCDHKeyInfo")
	}
	return b, nil
}

// Unmarshal bytes b into the ReplyKeyPack struct.
func (a *ReplyKeyPack) Unmarshal(b []byte) error {
	if _, err := asn1.Unmarshal(b, a); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "ReplyKeyPack unmarshal error")
	}
	return nil
}

// Marshal the ReplyKeyPack struct.
func (a *ReplyKeyPack) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling ReplyKeyPack")
	}
	return b, nil
}
