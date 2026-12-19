package rfc4757

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/md4"
)

// StringToKey returns a key derived from the string provided according to the definition in RFC 4757.
func StringToKey(secret string) ([]byte, error) {
	b := make([]byte, len(secret)*2, len(secret)*2)
	for i, r := range secret {
		u := fmt.Sprintf("%04x", r)
		c, err := hex.DecodeString(u)
		if err != nil {
			return []byte{}, errors.New("character could not be encoded")
		}
		// Swap round the two bytes to make little endian as we put into byte slice
		b[2*i] = c[1]
		b[2*i+1] = c[0]
	}
	r := bytes.NewReader(b)
	h := md4.New()
	_, err := io.Copy(h, r)
	if err != nil {
		return []byte{}, err
	}
	return h.Sum(nil), nil
}

// deriveKey1 returns K1 (the key of the encryption key derivation) and K2 (the key of the integrity checksum) as
// defined in RFC 4757 section 5. For the exportable key type (rc4-hmac-exp) K1 is derived from the "fortybits"
// constant and has its bytes 7..15 set to 0xab, K2 is the key before that.
func deriveKey1(key []byte, usage uint32, export bool) (k1, k2 []byte) {
	if !export {
		k := HMAC(key, UsageToMSMsgType(usage))
		return k, k
	}
	k2 = HMAC(key, append([]byte("fortybits\x00"), UsageToMSMsgType(usage)...))
	k1 = append([]byte(nil), k2...)
	for i := 7; i < len(k1); i++ {
		k1[i] = 0xab
	}
	return k1, k2
}

func deriveKeys(key, checksum []byte, usage uint32, export bool) (k1, k2, k3 []byte) {
	k1, k2 = deriveKey1(key, usage, export)
	k3 = HMAC(k1, checksum)
	return
}
