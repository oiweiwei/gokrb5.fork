package crypto

import (
	"encoding/hex"
	"testing"

	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/stretchr/testify/assert"
)

func TestRC4HMACEXP_DecryptMessage(t *testing.T) {
	t.Parallel()
	// the message is built by an independent implementation of the ENCRYPT function of RFC 4757 section 5
	// (export), usage 3 is the message type 8; it is not a published test vector.
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	msg, _ := hex.DecodeString("ba718f1871dcbecdb44a96006fb465f33b8a93bd627eec533a51dd727807568cfe")

	et, err := GetEtype(etypeID.RC4_HMAC_EXP)
	assert.NoError(t, err)
	assert.Equal(t, etypeID.RC4_HMAC_EXP, et.GetETypeID())

	pt, err := et.DecryptMessage(key, msg, 3)
	assert.NoError(t, err)
	assert.Equal(t, "export me", string(pt), "Plaintext not as expected")

	// the same message is not valid for rc4-hmac.
	_, err = RC4HMAC{}.DecryptMessage(key, msg, 3)
	assert.Error(t, err, "rc4-hmac accepted an export message")
}

func TestRC4HMACEXP_RoundTrip(t *testing.T) {
	t.Parallel()
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	var et RC4HMACEXP
	_, ct, err := et.EncryptMessage(key, []byte("round trip"), 1)
	assert.NoError(t, err)
	pt, err := et.DecryptMessage(key, ct, 1)
	assert.NoError(t, err)
	assert.Equal(t, "round trip", string(pt))
}
