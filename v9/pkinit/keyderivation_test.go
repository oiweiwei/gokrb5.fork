package pkinit

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/stretchr/testify/assert"
)

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 17)
	}
	return b
}

// RFC 4556 appendix B test vectors (K = 32 octets).
func TestOctetString2Key_RFC4556(t *testing.T) {
	t.Parallel()
	for i, tc := range []struct {
		x    []byte
		want string
	}{
		{make([]byte, 256), "5ee50d675c809fe59e4a7762c54b65837547eafb159bd8cdc75ffca5911e4c41"},
		{make([]byte, 128), "acf7707c08973ddfdb27cd361442ccfba355c8884cb472f37da636d07d56787e"},
		{pattern(128), "c442da585fcb80e43b47946f254093e37329d99001380db78371db3acf5c797e"},
		{pattern(77), "0053953b84c896f4eb385c3f2e751c4a590ed6ffadca6ff64f47ebeb8d780ffc"},
	} {
		assert.Equal(t, tc.want, hex.EncodeToString(KTruncate(32, tc.x)), "set %d K-truncate", i+1)
		k, err := OctetString2Key(tc.x, etypeID.AES256_CTS_HMAC_SHA1_96)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, tc.want, hex.EncodeToString(k.KeyValue), "set %d aes256", i+1)
		assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, k.KeyType)
	}
}

func TestOctetString2Key_etypes(t *testing.T) {
	t.Parallel()
	x := pattern(128)
	for _, tc := range []struct {
		etype int32
		size  int
	}{
		{etypeID.AES128_CTS_HMAC_SHA1_96, 16},
		{etypeID.AES256_CTS_HMAC_SHA1_96, 32},
		{etypeID.RC4_HMAC, 16},
		{etypeID.DES3_CBC_SHA1_KD, 24},
	} {
		k, err := OctetString2Key(x, tc.etype)
		if err != nil {
			t.Fatalf("etype %d: %v", tc.etype, err)
		}
		assert.Equal(t, tc.size, len(k.KeyValue), "etype %d", tc.etype)
	}
	_, err := OctetString2Key(x, 9999)
	assert.Error(t, err)
}

func TestDHReplyKey_nonces(t *testing.T) {
	t.Parallel()
	z := pattern(64)
	k1, _ := DHReplyKey(z, nil, nil, etypeID.AES256_CTS_HMAC_SHA1_96)
	k2, _ := OctetString2Key(z, etypeID.AES256_CTS_HMAC_SHA1_96)
	assert.Equal(t, k2, k1)
	k3, _ := DHReplyKey(z[:60], z[60:62], z[62:], etypeID.AES256_CTS_HMAC_SHA1_96)
	assert.True(t, bytes.Equal(k1.KeyValue, k3.KeyValue), "x is the concatenation")
}
