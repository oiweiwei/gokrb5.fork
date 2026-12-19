package crypto

import (
	"github.com/oiweiwei/gokrb5.fork/v9/crypto/rfc4757"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
)

// RC4HMACEXP implements Kerberos encryption type rc4-hmac-exp (RFC 4757, the exportable form of rc4-hmac).
type RC4HMACEXP struct {
	RC4HMAC
}

// GetETypeID returns the EType ID number.
func (e RC4HMACEXP) GetETypeID() int32 {
	return etypeID.RC4_HMAC_EXP
}

// EncryptMessage encrypts the message provided and concatenates it with the integrity hash to create an encrypted message.
func (e RC4HMACEXP) EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error) {
	b, err := rfc4757.EncryptMessage(key, message, usage, true, e)
	return []byte{}, b, err
}

// DecryptMessage decrypts the message provided and verifies the integrity of the message.
func (e RC4HMACEXP) DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error) {
	return rfc4757.DecryptMessage(key, ciphertext, usage, true, e)
}
