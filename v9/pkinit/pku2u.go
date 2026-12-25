package pkinit

import (
	"bytes"
	"encoding/hex"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/oiweiwei/gokrb5.fork/v9/asn1tools"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/keyusage"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/nametype"
	"github.com/oiweiwei/gokrb5.fork/v9/krberror"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

// PKU2U constants: draft-zhu-pku2u sections 3, 4 and 6.
const (
	// PKU2URealm is the PKU2U well-known realm name.
	PKU2URealm = "WELLKNOWN:PKU2U"
	// GSS_EXTS_FINISHED is the GSS extension type carrying KRB-FINISHED.
	GSS_EXTS_FINISHED = 2
	// TOK_ID_KRB_AS_REQ and TOK_ID_KRB_AS_REP are the PKU2U context token ids; the other
	// Kerberos messages use the RFC 4121 ids (spnego.TOK_ID_KRB_AP_REQ ...).
	TOK_ID_KRB_AS_REQ = "0500"
	TOK_ID_KRB_AS_REP = "0600"
)

// OIDPKU2U is id-kerberos-pku2u, the PKU2U GSS-API mechanism.
var OIDPKU2U = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 7}

// NullPrincipalName returns the PKU2U null principal WELLKNOWN/NULL (KRB_NT_WELLKNOWN).
func NullPrincipalName() types.PrincipalName {
	return types.PrincipalName{NameType: nametype.KRB_NT_WELLKNOWN, NameString: []string{"WELLKNOWN", "NULL"}}
}

// Metadata is the Windows pku2u NEGOEX INITIATOR_META_DATA / ACCEPTOR_META_DATA exchange
// (pku2u.dll PKU2UMetaData; not in the draft): the trust anchors of the sender and the target.
type Metadata struct {
	TrustedCertifiers []ExternalPrincipalIdentifier `asn1:"optional,explicit,tag:0"`
	TargetName        KRB5PrincipalName             `asn1:"optional,explicit,tag:1"`
}

// Unmarshal bytes b into the Metadata struct.
func (m *Metadata) Unmarshal(b []byte) error {
	rest, err := asn1.Unmarshal(b, m)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "PKU2U metadata unmarshal error")
	}
	if len(rest) != 0 {
		return krberror.NewErrorf(krberror.EncodingError, "trailing data after PKU2U metadata")
	}
	return nil
}

// Marshal the Metadata struct.
func (m *Metadata) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*m)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling PKU2U metadata")
	}
	return b, nil
}

// KRBFinished implements draft-zhu-pku2u KRB-FINISHED.
type KRBFinished struct {
	GSSMIC types.Checksum `asn1:"explicit,tag:1"`
}

// NewKRBFinished returns the KRB-FINISHED over tokens (all preceding context tokens with their
// InitialContextToken headers, concatenated in order) under the authenticator subkey, key usage 41.
func NewKRBFinished(subkey types.EncryptionKey, tokens []byte) (KRBFinished, error) {
	et, err := crypto.GetEtype(subkey.KeyType)
	if err != nil {
		return KRBFinished{}, krberror.Errorf(err, krberror.ChksumError, "KRB-FINISHED")
	}
	c, err := et.GetChecksumHash(subkey.KeyValue, tokens, keyusage.KEY_USAGE_FINISHED)
	if err != nil {
		return KRBFinished{}, krberror.Errorf(err, krberror.ChksumError, "KRB-FINISHED")
	}
	return KRBFinished{GSSMIC: types.Checksum{CksumType: et.GetHashID(), Checksum: c}}, nil
}

// Verify reports whether the gss-mic is the checksum of tokens under subkey.
func (k *KRBFinished) Verify(subkey types.EncryptionKey, tokens []byte) bool {
	et, err := crypto.GetEtype(subkey.KeyType)
	if err != nil || k.GSSMIC.CksumType != et.GetHashID() {
		return false
	}
	return et.VerifyChecksum(subkey.KeyValue, tokens, k.GSSMIC.Checksum, keyusage.KEY_USAGE_FINISHED)
}

// Unmarshal bytes b into the KRBFinished struct.
func (k *KRBFinished) Unmarshal(b []byte) error {
	if _, err := asn1.Unmarshal(b, k); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "KRB-FINISHED unmarshal error")
	}
	return nil
}

// Marshal the KRBFinished struct.
func (k *KRBFinished) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*k)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling KRB-FINISHED")
	}
	return b, nil
}

// ContextToken is a PKU2U context token: the RFC 2743 InitialContextToken header with
// OIDPKU2U, a two-octet TOK_ID and a Kerberos message (draft-zhu-pku2u section 6).
type ContextToken struct {
	OID     asn1.ObjectIdentifier
	TokID   []byte
	Message []byte
}

// NewContextToken returns a PKU2U token; tokID is a hex TOK_ID such as TOK_ID_KRB_AS_REQ.
func NewContextToken(tokID string, msg []byte) (ContextToken, error) {
	id, err := hex.DecodeString(tokID)
	if err != nil || len(id) != 2 {
		return ContextToken{}, krberror.NewErrorf(krberror.EncodingError, "invalid TOK_ID %q", tokID)
	}
	return ContextToken{OID: OIDPKU2U, TokID: id, Message: msg}, nil
}

// Marshal the ContextToken.
func (t *ContextToken) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(t.OID)
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling PKU2U token")
	}
	b = append(append(b, t.TokID...), t.Message...)
	return asn1tools.AddASNAppTag(b, 0), nil
}

// Unmarshal bytes b into the ContextToken.
func (t *ContextToken) Unmarshal(b []byte) error {
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(b, &rv)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "PKU2U token unmarshal error")
	}
	if len(rest) != 0 || rv.Class != asn1.ClassApplication || rv.Tag != 0 || !rv.IsCompound {
		return krberror.NewErrorf(krberror.EncodingError, "PKU2U token is not an InitialContextToken")
	}
	var oid asn1.ObjectIdentifier
	inner, err := asn1.Unmarshal(rv.Bytes, &oid)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "PKU2U token OID unmarshal error")
	}
	if len(inner) < 2 {
		return krberror.NewErrorf(krberror.EncodingError, "PKU2U token too short for TOK_ID")
	}
	t.OID, t.TokID, t.Message = oid, inner[:2:2], inner[2:]
	return nil
}

// IsTokID reports whether the token carries the hex TOK_ID tokID.
func (t *ContextToken) IsTokID(tokID string) bool {
	id, err := hex.DecodeString(tokID)
	return err == nil && bytes.Equal(t.TokID, id)
}
