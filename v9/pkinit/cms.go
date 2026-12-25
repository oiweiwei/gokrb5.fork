package pkinit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	stdasn1 "encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sort"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/oiweiwei/gokrb5.fork/v9/krberror"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// CMS object identifiers: https://tools.ietf.org/html/rfc5652, https://tools.ietf.org/html/rfc5754
var (
	OIDSignedData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDAttContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDAttMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDAttSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}

	OIDSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	OIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	OIDSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	OIDRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	OIDSHA1WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	OIDSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	OIDSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	OIDSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	OIDECPublicKey     = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	OIDECDSAWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	OIDECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	OIDECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
)

var asn1Null = asn1.RawValue{FullBytes: []byte{0x05, 0x00}}

// ContentInfo implements RFC 5652 ContentInfo. Content is the whole [0] EXPLICIT element
// (gofork asn1 writes a RawValue as is, ignoring field tags); NewContentInfo builds it.
type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}

// NewContentInfo returns the DER ContentInfo of contentType wrapping the DER content.
func NewContentInfo(contentType asn1.ObjectIdentifier, content []byte) ([]byte, error) {
	b, err := asn1.Marshal(ContentInfo{ContentType: contentType, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content}})
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling ContentInfo")
	}
	return b, nil
}

// SignedData implements RFC 5652 SignedData. Certificates and CRLs hold the
// [0] / [1] IMPLICIT SET OF elements as raw values.
type SignedData struct {
	Version          int
	DigestAlgorithms AlgorithmIdentifierSET
	EncapContentInfo EncapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      SignerInfoSET
}

// AlgorithmIdentifierSET is a SET OF AlgorithmIdentifier (the asn1 "set" tag would
// also turn each element into a SET; the SET name suffix does not).
type AlgorithmIdentifierSET []AlgorithmIdentifier

// SignerInfoSET is a SET OF SignerInfo.
type SignerInfoSET []SignerInfo

// EncapsulatedContentInfo implements RFC 5652 EncapsulatedContentInfo.
type EncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"optional,explicit,tag:0"`
}

// SignerInfo implements RFC 5652 SignerInfo. SID is an IssuerAndSerialNumber
// (version 1) or a [0] IMPLICIT SubjectKeyIdentifier (version 3).
type SignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// IssuerAndSerialNumber implements RFC 5652 IssuerAndSerialNumber.
type IssuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// Attribute implements RFC 5652 Attribute.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

var digestOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1: OIDSHA1, crypto.SHA256: OIDSHA256, crypto.SHA384: OIDSHA384, crypto.SHA512: OIDSHA512,
}

var rsaSigOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1: OIDSHA1WithRSA, crypto.SHA256: OIDSHA256WithRSA, crypto.SHA384: OIDSHA384WithRSA, crypto.SHA512: OIDSHA512WithRSA,
}

var ecdsaSigOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1: OIDECDSAWithSHA1, crypto.SHA256: OIDECDSAWithSHA256, crypto.SHA384: OIDECDSAWithSHA384, crypto.SHA512: OIDECDSAWithSHA512,
}

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	for h, o := range digestOIDs {
		if o.Equal(oid) {
			return h, true
		}
	}
	return 0, false
}

// NewIssuerAndSerialNumber returns the DER IssuerAndSerialNumber of cert
// (ExternalPrincipalIdentifier issuerAndSerialNumber, CMS signer id).
func NewIssuerAndSerialNumber(cert *x509.Certificate) ([]byte, error) {
	b, err := asn1.Marshal(IssuerAndSerialNumber{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, SerialNumber: cert.SerialNumber})
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling IssuerAndSerialNumber")
	}
	return b, nil
}

func marshalSet(elems [][]byte) []byte {
	sort.Slice(elems, func(i, j int) bool { return bytes.Compare(elems[i], elems[j]) < 0 })
	return bytes.Join(elems, nil)
}

// SignData returns the DER ContentInfo of a SignedData over content with eContentType
// contentType, signed by key for cert (signed attributes content-type and message-digest,
// signer identified by issuer and serial number). chain is the extra certificates to carry
// (no root); hash 0 means SHA-256.
func SignData(contentType asn1.ObjectIdentifier, content []byte, cert *x509.Certificate, chain []*x509.Certificate, key crypto.Signer, hash crypto.Hash) ([]byte, error) {
	if hash == 0 {
		hash = crypto.SHA256
	}
	dOID, ok := digestOIDs[hash]
	if !ok || !hash.Available() {
		return nil, krberror.NewErrorf(krberror.KRBMsgError, "CMS digest %v not supported", hash)
	}
	h := hash.New()
	h.Write(content)
	digest := h.Sum(nil)

	var attrs [][]byte
	for _, a := range []struct {
		t asn1.ObjectIdentifier
		v interface{}
	}{{OIDAttContentType, contentType}, {OIDAttMessageDigest, digest}} {
		v, err := asn1.Marshal(a.v)
		if err != nil {
			return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling CMS attribute")
		}
		b, err := asn1.Marshal(Attribute{Type: a.t, Values: []asn1.RawValue{{FullBytes: v}}})
		if err != nil {
			return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling CMS attribute")
		}
		attrs = append(attrs, b)
	}
	attrBytes := marshalSet(attrs)
	signed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrBytes})
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling CMS signed attributes")
	}

	var sigAlg AlgorithmIdentifier
	var sig []byte
	switch key.Public().(type) {
	case *rsa.PublicKey:
		sigAlg = AlgorithmIdentifier{Algorithm: rsaSigOIDs[hash], Parameters: asn1Null}
	case *ecdsa.PublicKey:
		sigAlg = AlgorithmIdentifier{Algorithm: ecdsaSigOIDs[hash]}
	default:
		return nil, krberror.NewErrorf(krberror.KRBMsgError, "CMS signer key type %T not supported", key.Public())
	}
	h = hash.New()
	h.Write(signed)
	sig, err = key.Sign(rand.Reader, h.Sum(nil), hash)
	if err != nil {
		return nil, krberror.Errorf(err, krberror.KRBMsgError, "CMS signature failed")
	}

	sid, err := NewIssuerAndSerialNumber(cert)
	if err != nil {
		return nil, err
	}
	var certs [][]byte
	for _, c := range append([]*x509.Certificate{cert}, chain...) {
		certs = append(certs, c.Raw)
	}
	sd := SignedData{
		Version:          3,
		DigestAlgorithms: AlgorithmIdentifierSET{{Algorithm: dOID, Parameters: asn1Null}},
		EncapContentInfo: EncapsulatedContentInfo{EContentType: contentType, EContent: content},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: marshalSet(certs)},
		SignerInfos: SignerInfoSET{{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: sid},
			DigestAlgorithm:    AlgorithmIdentifier{Algorithm: dOID, Parameters: asn1Null},
			SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrBytes},
			SignatureAlgorithm: sigAlg,
			Signature:          sig,
		}},
	}
	sdb, err := asn1.Marshal(sd)
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling SignedData")
	}
	return NewContentInfo(OIDSignedData, sdb)
}

// Unmarshal a DER ContentInfo carrying a SignedData, or a bare SignedData, into sd. The parse uses cryptobyte:
// gofork asn1 matches a RawValue field regardless of its tag, so the optional [0] / [1]
// RawValues cannot be decoded by struct tags.
func (sd *SignedData) Unmarshal(b []byte) error {
	if err := sd.unmarshal(b); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "SignedData unmarshal error")
	}
	return nil
}

// IsBareSignedData reports whether b is a SignedData without the ContentInfo wrapper:
// Windows PKU2U sends signedAuthPack so (a SEQUENCE starting with the CMS version).
func IsBareSignedData(b []byte) bool {
	in := cryptobyte.String(b)
	var seq cryptobyte.String
	return in.ReadASN1(&seq, cbasn1.SEQUENCE) && seq.PeekASN1Tag(cbasn1.INTEGER)
}

// SignedDataContent returns the DER SignedData inside a ContentInfo (b as is if bare).
func SignedDataContent(b []byte) ([]byte, error) {
	if IsBareSignedData(b) {
		return b, nil
	}
	in := cryptobyte.String(b)
	var ci, content cryptobyte.String
	var ct stdasn1.ObjectIdentifier
	if !in.ReadASN1(&ci, cbasn1.SEQUENCE) || !in.Empty() ||
		!ci.ReadASN1ObjectIdentifier(&ct) ||
		!ci.ReadASN1(&content, cbasn1.Tag(0).Constructed().ContextSpecific()) || !ci.Empty() {
		return nil, errors.New("malformed ContentInfo")
	}
	if !ct.Equal(stdasn1.ObjectIdentifier(OIDSignedData)) {
		return nil, fmt.Errorf("ContentInfo content type %v is not signedData", ct)
	}
	return content, nil
}

func (sd *SignedData) unmarshal(b []byte) error {
	inner, err := SignedDataContent(b)
	if err != nil {
		return err
	}
	content := cryptobyte.String(inner)
	var body cryptobyte.String
	if !content.ReadASN1(&body, cbasn1.SEQUENCE) || !content.Empty() {
		return errors.New("malformed SignedData")
	}
	*sd = SignedData{}
	var algs, encap, infos cryptobyte.String
	if !body.ReadASN1Integer(&sd.Version) || !body.ReadASN1Element(&algs, cbasn1.SET) || !body.ReadASN1Element(&encap, cbasn1.SEQUENCE) {
		return errors.New("malformed SignedData")
	}
	if _, err := asn1.Unmarshal(algs, &sd.DigestAlgorithms); err != nil {
		return err
	}
	if _, err := asn1.Unmarshal(encap, &sd.EncapContentInfo); err != nil {
		return err
	}
	if sd.Certificates, err = readOptionalRaw(&body, 0); err != nil {
		return err
	}
	if sd.CRLs, err = readOptionalRaw(&body, 1); err != nil {
		return err
	}
	if !body.ReadASN1(&infos, cbasn1.SET) || !body.Empty() {
		return errors.New("malformed SignedData signerInfos")
	}
	for !infos.Empty() {
		var si SignerInfo
		if err := si.unmarshal(&infos); err != nil {
			return err
		}
		sd.SignerInfos = append(sd.SignerInfos, si)
	}
	return nil
}

func (si *SignerInfo) unmarshal(in *cryptobyte.String) error {
	var seq, sid, dalg, salg, sig cryptobyte.String
	var tag cbasn1.Tag
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1Integer(&si.Version) || !seq.ReadAnyASN1Element(&sid, &tag) {
		return errors.New("malformed SignerInfo")
	}
	si.SID = rawValue(sid, tag)
	if !seq.ReadASN1Element(&dalg, cbasn1.SEQUENCE) {
		return errors.New("malformed SignerInfo digestAlgorithm")
	}
	if _, err := asn1.Unmarshal(dalg, &si.DigestAlgorithm); err != nil {
		return err
	}
	var err error
	if si.SignedAttrs, err = readOptionalRaw(&seq, 0); err != nil {
		return err
	}
	if !seq.ReadASN1Element(&salg, cbasn1.SEQUENCE) || !seq.ReadASN1(&sig, cbasn1.OCTET_STRING) {
		return errors.New("malformed SignerInfo signature")
	}
	if _, err := asn1.Unmarshal(salg, &si.SignatureAlgorithm); err != nil {
		return err
	}
	si.Signature = sig
	if si.UnsignedAttrs, err = readOptionalRaw(&seq, 1); err != nil {
		return err
	}
	if !seq.Empty() {
		return errors.New("trailing data in SignerInfo")
	}
	return nil
}

// readOptionalRaw reads an optional [n] IMPLICIT constructed element as a RawValue.
func readOptionalRaw(in *cryptobyte.String, n uint8) (asn1.RawValue, error) {
	tag := cbasn1.Tag(n).Constructed().ContextSpecific()
	if !in.PeekASN1Tag(tag) {
		return asn1.RawValue{}, nil
	}
	var el cryptobyte.String
	if !in.ReadASN1Element(&el, tag) {
		return asn1.RawValue{}, fmt.Errorf("malformed [%d] element", n)
	}
	return rawValue(el, tag), nil
}

// rawValue converts a cryptobyte element with its tag into a gofork RawValue.
func rawValue(el cryptobyte.String, tag cbasn1.Tag) asn1.RawValue {
	full := []byte(el)
	var content cryptobyte.String
	el.ReadASN1(&content, tag)
	return asn1.RawValue{
		Class:      int(tag) >> 6,
		Tag:        int(tag) & 0x1f,
		IsCompound: tag&0x20 != 0,
		Bytes:      content,
		FullBytes:  full,
	}
}

// Certs returns the certificates the SignedData carries.
func (sd *SignedData) Certs() ([]*x509.Certificate, error) {
	if len(sd.Certificates.Bytes) == 0 {
		return nil, nil
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "SignedData certificates")
	}
	return certs, nil
}

// signerCert finds the certificate si names among certs.
func (si *SignerInfo) signerCert(certs []*x509.Certificate) (*x509.Certificate, error) {
	switch {
	case si.SID.Class == asn1.ClassUniversal && si.SID.Tag == asn1.TagSequence:
		var ias IssuerAndSerialNumber
		if _, err := asn1.Unmarshal(si.SID.FullBytes, &ias); err != nil {
			return nil, krberror.Errorf(err, krberror.EncodingError, "SignerInfo sid unmarshal error")
		}
		for _, c := range certs {
			if c.SerialNumber.Cmp(ias.SerialNumber) == 0 && bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) {
				return c, nil
			}
		}
	case si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == 0:
		for _, c := range certs {
			if len(c.SubjectKeyId) != 0 && bytes.Equal(c.SubjectKeyId, si.SID.Bytes) {
				return c, nil
			}
		}
	default:
		return nil, krberror.NewErrorf(krberror.EncodingError, "SignerInfo sid has unknown form")
	}
	return nil, krberror.NewErrorf(krberror.KRBMsgError, "signer certificate not found")
}

// Verify checks the signature of the single SignerInfo against the signer certificate found
// in the SignedData certificates plus extra (e.g. a kdcPkId-known certificate), and the
// content-type and message-digest attributes. It returns the signer certificate and the
// eContent. It does not validate the certificate chain: do that with x509.Certificate.Verify.
func (sd *SignedData) Verify(extra ...*x509.Certificate) (*x509.Certificate, []byte, error) {
	if len(sd.SignerInfos) != 1 {
		return nil, nil, krberror.NewErrorf(krberror.KRBMsgError, "SignedData has %d signers, want 1", len(sd.SignerInfos))
	}
	si := &sd.SignerInfos[0]
	certs, err := sd.Certs()
	if err != nil {
		return nil, nil, err
	}
	cert, err := si.signerCert(append(certs, extra...))
	if err != nil {
		return nil, nil, err
	}
	hash, ok := hashFromOID(si.DigestAlgorithm.Algorithm)
	if !ok || !hash.Available() {
		return nil, nil, krberror.NewErrorf(krberror.KRBMsgError, "CMS digest %v not supported", si.DigestAlgorithm.Algorithm)
	}
	content := sd.EncapContentInfo.EContent
	h := hash.New()
	h.Write(content)
	digest := h.Sum(nil)

	signed := content
	if len(si.SignedAttrs.FullBytes) != 0 {
		if err := si.checkAttributes(sd.EncapContentInfo.EContentType, digest); err != nil {
			return nil, nil, err
		}
		signed = append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...)
	}
	h = hash.New()
	h.Write(signed)
	sum := h.Sum(nil)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		err = rsa.VerifyPKCS1v15(pub, hash, sum, si.Signature)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, sum, si.Signature) {
			err = fmt.Errorf("ecdsa verification failed")
		}
	default:
		err = fmt.Errorf("public key type %T not supported", pub)
	}
	if err != nil {
		return nil, nil, krberror.Errorf(err, krberror.KRBMsgError, "CMS signature invalid")
	}
	return cert, content, nil
}

func (si *SignerInfo) checkAttributes(contentType asn1.ObjectIdentifier, digest []byte) error {
	var attrs []Attribute
	in := cryptobyte.String(si.SignedAttrs.Bytes)
	for !in.Empty() {
		var a, set cryptobyte.String
		var oid stdasn1.ObjectIdentifier
		if !in.ReadASN1(&a, cbasn1.SEQUENCE) || !a.ReadASN1ObjectIdentifier(&oid) || !a.ReadASN1(&set, cbasn1.SET) || !a.Empty() {
			return krberror.NewErrorf(krberror.EncodingError, "CMS signed attributes unmarshal error")
		}
		attr := Attribute{Type: asn1.ObjectIdentifier(oid)}
		for !set.Empty() {
			var v cryptobyte.String
			var tag cbasn1.Tag
			if !set.ReadAnyASN1Element(&v, &tag) {
				return krberror.NewErrorf(krberror.EncodingError, "CMS signed attributes unmarshal error")
			}
			attr.Values = append(attr.Values, rawValue(v, tag))
		}
		attrs = append(attrs, attr)
	}
	var haveType, haveDigest bool
	for _, a := range attrs {
		if len(a.Values) != 1 {
			continue
		}
		switch {
		case a.Type.Equal(OIDAttContentType):
			var oid asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(a.Values[0].FullBytes, &oid); err != nil || !oid.Equal(contentType) {
				return krberror.NewErrorf(krberror.KRBMsgError, "CMS content-type attribute does not match eContentType")
			}
			haveType = true
		case a.Type.Equal(OIDAttMessageDigest):
			var d []byte
			if _, err := asn1.Unmarshal(a.Values[0].FullBytes, &d); err != nil || subtle.ConstantTimeCompare(d, digest) != 1 {
				return krberror.NewErrorf(krberror.KRBMsgError, "CMS message-digest attribute does not match content")
			}
			haveDigest = true
		}
	}
	if !haveType || !haveDigest {
		return krberror.NewErrorf(krberror.KRBMsgError, "CMS signed attributes lack content-type or message-digest")
	}
	return nil
}

// VerifySignedData unmarshals the DER ContentInfo b, verifies it (see SignedData.Verify) and
// checks that the eContentType is contentType.
func VerifySignedData(b []byte, contentType asn1.ObjectIdentifier, extra ...*x509.Certificate) (*x509.Certificate, []byte, error) {
	var sd SignedData
	if err := sd.Unmarshal(b); err != nil {
		return nil, nil, err
	}
	if !sd.EncapContentInfo.EContentType.Equal(contentType) {
		return nil, nil, krberror.NewErrorf(krberror.KRBMsgError, "SignedData eContentType %v, want %v", sd.EncapContentInfo.EContentType, contentType)
	}
	return sd.Verify(extra...)
}
