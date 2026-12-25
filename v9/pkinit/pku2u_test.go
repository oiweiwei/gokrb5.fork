package pkinit

import (
	"crypto/x509/pkix"
	stdasn1 "encoding/asn1"
	"encoding/hex"
	"testing"

	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/nametype"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
	"github.com/stretchr/testify/assert"
)

// windowsMetadata is the pku2u INITIATOR_META_DATA exchange of a Windows 10 19044
// Entra-joined client (go-ssp negoex/windows_test.go windowsInitiator, msrpc-reference EXP-SSP-098).
const windowsMetadata = "30818ca05530533051804f304d314b304906035504031e42004d0053002d004f007200670061006e0069007a006100740069006f006e002d005000320050002d0041006300630065007300730020005b0032003000320036005da1333031a0111b0f57454c4c4b4e4f574e3a504b553255a11c301aa003020102a11330111b04636966731b096e65676f6578737276"

func TestMetadata_Windows(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(windowsMetadata)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	assert.Equal(t, 143, len(b))
	var m Metadata
	if err := m.Unmarshal(b); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	assert.Equal(t, PKU2URealm, m.TargetName.Realm)
	assert.Equal(t, nametype.KRB_NT_SRV_INST, m.TargetName.PrincipalName.NameType)
	assert.Equal(t, []string{"cifs", "negoexsrv"}, m.TargetName.PrincipalName.NameString)
	if assert.Equal(t, 1, len(m.TrustedCertifiers)) {
		epi := m.TrustedCertifiers[0]
		assert.Nil(t, epi.IssuerAndSerialNumber)
		assert.Nil(t, epi.SubjectKeyIdentifier)
		var name pkix.RDNSequence
		if _, err := stdasn1.Unmarshal(epi.SubjectName, &name); err != nil {
			t.Fatalf("subjectName: %v", err)
		}
		var n pkix.Name
		n.FillFromRDNSequence(&name)
		assert.Equal(t, "MS-Organization-P2P-Access [2026]", n.CommonName)
	}
	b2, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	assert.Equal(t, b, b2, "marshalled bytes not as expected")
}

func TestMetadata_Unmarshal_negative(t *testing.T) {
	t.Parallel()
	b, _ := hex.DecodeString(windowsMetadata)
	for _, tc := range []struct {
		name string
		b    []byte
	}{
		{"empty", nil},
		{"truncated", b[:100]},
		{"trailing", append(append([]byte{}, b...), 0)},
		{"not a sequence", []byte{0x04, 0x00}},
	} {
		var m Metadata
		assert.Error(t, m.Unmarshal(tc.b), tc.name)
	}
}

func TestKRBFinished(t *testing.T) {
	t.Parallel()
	for _, et := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC} {
		key, err := OctetString2Key([]byte("pku2u test key"), et)
		if err != nil {
			t.Fatal(err)
		}
		tokens := []byte("initiator token|acceptor token")
		f, err := NewKRBFinished(key, tokens)
		if err != nil {
			t.Fatalf("etype %d: %v", et, err)
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, byte(0xa1), b[2], "gss-mic is [1]")
		var f2 KRBFinished
		if err := f2.Unmarshal(b); err != nil {
			t.Fatal(err)
		}
		assert.True(t, f2.Verify(key, tokens), "etype %d verify", et)
		assert.False(t, f2.Verify(key, tokens[1:]), "etype %d tampered tokens", et)
		other, _ := OctetString2Key([]byte("other"), et)
		assert.False(t, f2.Verify(other, tokens), "etype %d wrong key", et)
	}
}

func TestContextToken(t *testing.T) {
	t.Parallel()
	tok, err := NewContextToken(TOK_ID_KRB_AS_REQ, []byte{0x6a, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	b, err := tok.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "600c06062b0601050207"+"0500"+"6a00", hex.EncodeToString(b))
	var tok2 ContextToken
	if err := tok2.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.True(t, tok2.OID.Equal(OIDPKU2U))
	assert.True(t, tok2.IsTokID(TOK_ID_KRB_AS_REQ))
	assert.False(t, tok2.IsTokID(TOK_ID_KRB_AS_REP))
	assert.Equal(t, []byte{0x6a, 0x00}, tok2.Message)
	for _, bad := range []string{"", "300406022a03", "600406022a03", "6003060100"} {
		bb, _ := hex.DecodeString(bad)
		assert.Error(t, tok2.Unmarshal(bb), bad)
	}
	_, err = NewContextToken("05", nil)
	assert.Error(t, err)
}

func TestNullPrincipalName(t *testing.T) {
	t.Parallel()
	assert.Equal(t, types.PrincipalName{NameType: 11, NameString: []string{"WELLKNOWN", "NULL"}}, NullPrincipalName())
}
