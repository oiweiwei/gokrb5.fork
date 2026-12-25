package pkinit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
	"github.com/stretchr/testify/assert"
)

// TestPKINITExchange runs the DH PKINIT exchange through every message type: AuthPack in a
// signed PA-PK-AS-REQ, KDCDHKeyInfo in a signed PA-PK-AS-REP, both sides derive the reply key.
func TestPKINITExchange(t *testing.T) {
	t.Parallel()
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ccert, scert := testCert(t, ckey, "client", 1), testCert(t, skey, "kdc", 2)
	reqBody := []byte{0x30, 0x02, 0x05, 0x00}
	now := time.Date(2026, 12, 25, 10, 0, 0, 123456000, time.UTC)

	// Client.
	dh, err := GenerateDHKey(nil, MODPGroup14)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := dh.SubjectPublicKeyInfo()
	ap := AuthPack{PKAuthenticator: NewPKAuthenticator(now, 42, reqBody), ClientPublicValue: spki}
	apb, err := ap.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignData(OIDPKInitAuthData, apb, ccert, nil, ckey, crypto.SHA1)
	if err != nil {
		t.Fatal(err)
	}
	ias, _ := NewIssuerAndSerialNumber(scert)
	req := PAPKASReq{SignedAuthPack: signed, TrustedCertifiers: []ExternalPrincipalIdentifier{{IssuerAndSerialNumber: ias}}}
	reqb, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	// KDC.
	var req2 PAPKASReq
	if err := req2.Unmarshal(reqb); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, req, req2)
	signer, apb2, err := VerifySignedData(req2.SignedAuthPack, OIDPKInitAuthData)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, ccert.Raw, signer.Raw)
	var ap2 AuthPack
	if err := ap2.Unmarshal(apb2); err != nil {
		t.Fatal(err)
	}
	assert.True(t, ap2.PKAuthenticator.VerifyChecksum(reqBody))
	assert.False(t, ap2.PKAuthenticator.VerifyChecksum(reqBody[1:]))
	assert.Equal(t, 123456, ap2.PKAuthenticator.Cusec)
	assert.Equal(t, now.Truncate(time.Second), ap2.PKAuthenticator.CTime)
	params, y, err := ParseDHSubjectPublicKeyInfo(ap2.ClientPublicValue)
	if err != nil {
		t.Fatal(err)
	}
	kdh, _ := GenerateDHKey(nil, params)
	zk, _ := kdh.SharedSecret(y)
	pv, _ := kdh.PublicValue()
	ki := KDCDHKeyInfo{SubjectPublicKey: pv, Nonce: ap2.PKAuthenticator.Nonce}
	kib, _ := ki.Marshal()
	dhSigned, err := SignData(OIDPKInitDHKeyData, kib, scert, nil, skey, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep := PAPKASRep{DHInfo: DHRepInfo{DHSignedData: dhSigned}}
	repb, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, byte(0xa0), repb[0], "dhInfo [0] explicit")
	kkey, _ := DHReplyKey(zk, nil, nil, etypeID.AES256_CTS_HMAC_SHA1_96)

	// Client.
	var rep2 PAPKASRep
	if err := rep2.Unmarshal(repb); err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, rep2.EncKeyPack)
	_, kib2, err := VerifySignedData(rep2.DHInfo.DHSignedData, OIDPKInitDHKeyData)
	if err != nil {
		t.Fatal(err)
	}
	var ki2 KDCDHKeyInfo
	if err := ki2.Unmarshal(kib2); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, int64(42), ki2.Nonce)
	ys, err := ParseDHPublicValue(ki2.SubjectPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	zc, _ := dh.SharedSecret(ys)
	ckeyr, _ := DHReplyKey(zc, nil, nil, etypeID.AES256_CTS_HMAC_SHA1_96)
	assert.Equal(t, kkey, ckeyr, "reply key")
}

func TestPAPKASRep_encKeyPack(t *testing.T) {
	t.Parallel()
	rep := PAPKASRep{EncKeyPack: []byte{1, 2, 3}}
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "8103010203", hex.EncodeToString(b))
	var rep2 PAPKASRep
	if err := rep2.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, rep, rep2)
	for _, bad := range []string{"", "a203300100", "a0023000"} {
		bb, _ := hex.DecodeString(bad)
		assert.Error(t, rep2.Unmarshal(bb), bad)
	}
}

func TestReplyKeyPack(t *testing.T) {
	t.Parallel()
	r := ReplyKeyPack{
		ReplyKey:   types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		ASChecksum: types.Checksum{CksumType: 16, Checksum: make([]byte, 12)},
	}
	b, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var r2 ReplyKeyPack
	if err := r2.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, r, r2)
}
