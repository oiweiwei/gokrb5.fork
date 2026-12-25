package pkinit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/stretchr/testify/assert"
)

func testCert(t *testing.T, key crypto.Signer, cn string, serial int64) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		SubjectKeyId: []byte{byte(serial), 1, 2, 3},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignVerifySignedData(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte{0x30, 0x03, 0x02, 0x01, 0x07}
	for _, tc := range []struct {
		name string
		key  crypto.Signer
		hash crypto.Hash
	}{
		{"rsa sha1", rsaKey, crypto.SHA1},
		{"rsa sha256", rsaKey, 0},
		{"rsa sha512", rsaKey, crypto.SHA512},
		{"ecdsa sha256", ecKey, crypto.SHA256},
	} {
		cert := testCert(t, tc.key, "signer", 7)
		b, err := SignData(OIDPKInitAuthData, content, cert, nil, tc.key, tc.hash)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		signer, got, err := VerifySignedData(b, OIDPKInitAuthData)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		assert.Equal(t, content, got, tc.name)
		assert.Equal(t, cert.Raw, signer.Raw, tc.name)
		var sd SignedData
		if err := sd.Unmarshal(b); err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, 3, sd.Version, "%s: version 3 for a non-data eContentType", tc.name)

		_, _, err = VerifySignedData(b, OIDPKInitDHKeyData)
		assert.Error(t, err, "%s: wrong eContentType", tc.name)
	}
}

func TestVerifySignedData_negative(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t, key, "signer", 7)
	content := []byte{0x04, 0x01, 0x2a}
	b, err := SignData(OIDPKInitDHKeyData, content, cert, nil, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	reencode := func(sd SignedData) []byte {
		sdb, err := asn1.Marshal(sd)
		if err != nil {
			t.Fatal(err)
		}
		out, err := NewContentInfo(OIDSignedData, sdb)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	parse := func() SignedData {
		var sd SignedData
		if err := sd.Unmarshal(b); err != nil {
			t.Fatal(err)
		}
		return sd
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other := testCert(t, otherKey, "other", 7)

	for _, tc := range []struct {
		name  string
		b     func() []byte
		extra []*x509.Certificate
	}{
		{"tampered eContent", func() []byte {
			sd := parse()
			sd.EncapContentInfo.EContent = []byte{0x04, 0x01, 0x2b}
			return reencode(sd)
		}, nil},
		{"tampered signature", func() []byte {
			sd := parse()
			sig := append([]byte{}, sd.SignerInfos[0].Signature...)
			sig[len(sig)-1] ^= 1
			sd.SignerInfos[0].Signature = sig
			return reencode(sd)
		}, nil},
		{"no signed attributes", func() []byte {
			sd := parse()
			sd.SignerInfos[0].SignedAttrs = asn1.RawValue{}
			return reencode(sd)
		}, nil},
		{"wrong signer certificate", func() []byte {
			sd := parse()
			sd.Certificates = asn1.RawValue{}
			return reencode(sd)
		}, []*x509.Certificate{other}},
		{"signer certificate missing", func() []byte {
			sd := parse()
			sd.Certificates = asn1.RawValue{}
			return reencode(sd)
		}, nil},
		{"two signers", func() []byte {
			sd := parse()
			sd.SignerInfos = append(sd.SignerInfos, sd.SignerInfos[0])
			return reencode(sd)
		}, nil},
		{"not signedData", func() []byte {
			out, _ := NewContentInfo(OIDPKInitAuthData, []byte{0x30, 0x00})
			return out
		}, nil},
		{"garbage", func() []byte { return []byte{0x30, 0x01} }, nil},
	} {
		_, _, err := VerifySignedData(tc.b(), OIDPKInitDHKeyData, tc.extra...)
		assert.Error(t, err, tc.name)
	}
	// The same certificate given out of band (kdcPkId) still verifies.
	sd := parse()
	sd.Certificates = asn1.RawValue{}
	_, _, err = VerifySignedData(reencode(sd), OIDPKInitDHKeyData, cert)
	assert.NoError(t, err, "out-of-band signer certificate")
}

// opensslSignedData is "openssl cms -sign -binary -nodetach -econtent_type 1.3.6.1.5.2.3.1"
// (OpenSSL 3, RSA 2048, SHA-256, self-signed CN=ossl) over 3003020107.
const opensslSignedData = "3082057906092a864886f70d010702a082056a30820566020103310d300b0609608648016503040201301206072b060105020301a00704053003020107a0820303308202ff308201e7a0030201020214461a478352d8c007d2fc87a51d2e8f75aa9b13b1300d06092a864886f70d01010b0500300f310d300b06035504030c046f73736c301e170d3236313232353132323532305a170d3236313232363132323532305a300f310d300b06035504030c046f73736c30820122300d06092a864886f70d01010105000382010f003082010a0282010100d0f1b01dffd7a92c127ef47124347baa4ac9e5e8f6bd78a763952e87a031644f09bb47ffd61042b1fe75844e6a182c11e0b5770eadd66f72d1a3ca4f69858173c80f09c0980ab1a6e12ab7d4e59fb0189521186c5537ecb2fb06c814bf0f5fd07faa714b32bfce67f9a3956a8993778881c3a50cbb66bbff48e35a6c7105b17af60cf36f9e2538aa87233ada0919fb2383fe49e6f99fb4d3b065b31bf8e9d6fc6e0c78ecf4665a80e1e26514b6ca59a25cd7a21f8817dc5303f07af1eeea4f50ccb7207063c642dde6c0e914c51c45c9bd82abf5f4112bba336d804a70f0c8b4e59c55649f1447800e3d9999c32a5ff84a59a8021a1d2581ede53c57971e2c370203010001a3533051301d0603551d0e041604142d196927565ed12e2df065d12dd22191080f3b53301f0603551d230418301680142d196927565ed12e2df065d12dd22191080f3b53300f0603551d130101ff040530030101ff300d06092a864886f70d01010b05000382010100c01d0020f5e66b892ebf3aac43145394df1857456a56d584339a7a160d3a2542ab7c041e80bed44a903e44f02e07537ad3c03e3366f606fbfb5cf9cb2257147b07b217aa85dc436b622fdf5015b9472bb755aaa42a4c39d042b14ad7992659fc09f479191c04b040cf9a5619cb3037ee69cbe22f9fcde3113775fe7bad1a24b9b0c7c61a1ef65eeca54230f9484609edb55d7fea57ff5d7200a0f6ccbc921bb8161adb06a5203b6f62e56e63c2accfa17ea6175c53434798278823c1e3a55f661ab9d5cd0c9e8c17096dd654270d3ebd167efb05ccb0b07970b426330e45618091a65cd244a7cfeebc8dfaa03eff2b281fb1ec88fbd4c3547ba55008044fa04031820235308202310201013027300f310d300b06035504030c046f73736c0214461a478352d8c007d2fc87a51d2e8f75aa9b13b1300b0609608648016503040201a081e2301606092a864886f70d010903310906072b060105020301301c06092a864886f70d010905310f170d3236313232353132323532305a302f06092a864886f70d01090431220420eceda61045db145d209debf0d245e44b5b1cc52e3c04266aa2a486fdb6a2b285307906092a864886f70d01090f316c306a300b060960864801650304012a300b0609608648016503040116300b0609608648016503040102300a06082a864886f70d0307300e06082a864886f70d030202020080300d06082a864886f70d0302020140300706052b0e030207300d06082a864886f70d0302020128300d06092a864886f70d010101050004820100a808a8c725c421744d6b3fd1d879dc722f6586b2a02ffb8d4f57c727a0c6b8ce7a1d5e2e9acc147a1acd33f4f5b6b9a85faa99cf55020372dbd13e5f0a7e75ee78976c01264a703e58b3cc18b8453cf2f31354776e5bc7d3c36ed48b5c92d3fe94d9b1ca41423687b4948b8c5bb59f03e487eb488e79e55d56e0a09008df1624a5931ec7346dd76cc808aa18aa69fd206203e77c02d019602f451867c96d2f7b3e0704f1d7fa8009a57469e601b10b3e9c4a64c0970aca1a63b4efc4268b5816ab6948772f4a34c8ebe61af70c0ecc6f5e42b6716a0d81ddfc151e76edd0074fc1f3178f5992b8abcce69fa39a1ccaf56c53016d2189164982a8959db1925b31"

func TestVerifySignedData_OpenSSL(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(opensslSignedData)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	signer, content, err := VerifySignedData(b, OIDPKInitAuthData)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "ossl", signer.Subject.CommonName)
	assert.Equal(t, []byte{0x30, 0x03, 0x02, 0x01, 0x07}, content)
}

// Windows 10 (19044) PKU2U puts a bare SignedData, no ContentInfo, into
// PA-PK-AS-REQ signedAuthPack. Parse-only: the vector's names were replaced with
// strings of equal length, so the signature and the certificate signature no longer verify.
func TestSignedData_BareWindowsPKU2U(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/pku2u-windows10-signedauthpack.der")
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, IsBareSignedData(b))
	var sd SignedData
	if err := sd.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 3, sd.Version)
	assert.True(t, sd.EncapContentInfo.EContentType.Equal(OIDPKInitAuthData))
	assert.Len(t, sd.SignerInfos, 1)
	certs, err := sd.Certs()
	if err != nil {
		t.Fatal(err)
	}
	assert.Len(t, certs, 1)
}

func TestVerifySignedData_Bare(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t, key, "signer", 9)
	content := []byte{0x30, 0x03, 0x02, 0x01, 0x07}
	ci, err := SignData(OIDPKInitAuthData, content, cert, nil, key, crypto.SHA1)
	if err != nil {
		t.Fatal(err)
	}
	assert.False(t, IsBareSignedData(ci))
	bare, err := SignedDataContent(ci)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, IsBareSignedData(bare))
	_, got, err := VerifySignedData(bare, OIDPKInitAuthData)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, content, got)
}
