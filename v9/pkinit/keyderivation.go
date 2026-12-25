package pkinit

import (
	"crypto/sha1"

	"github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/krberror"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

// KTruncate returns the first k octets of SHA1(0x00 | x) | SHA1(0x01 | x) | ...
// (RFC 4556 section 3.2.3.1).
func KTruncate(k int, x []byte) []byte {
	out := make([]byte, 0, k+sha1.Size)
	for i := 0; len(out) < k; i++ {
		h := sha1.New()
		h.Write([]byte{byte(i)})
		h.Write(x)
		out = h.Sum(out)
	}
	return out[:k]
}

// OctetString2Key implements RFC 4556 octetstring2key for etype etypeID:
// random-to-key(K-truncate(...)) with K the etype's key-generation seed length.
func OctetString2Key(x []byte, etypeID int32) (types.EncryptionKey, error) {
	et, err := crypto.GetEtype(etypeID)
	if err != nil {
		return types.EncryptionKey{}, krberror.Errorf(err, krberror.EncryptingError, "octetstring2key")
	}
	return types.EncryptionKey{
		KeyType:  etypeID,
		KeyValue: et.RandomToKey(KTruncate(et.GetKeySeedBitLength()/8, x)),
	}, nil
}

// DHReplyKey returns the AS reply key octetstring2key(DHSharedSecret | n_c | n_k);
// the nonces are nil unless the DH keys are reused.
func DHReplyKey(sharedSecret, clientDHNonce, serverDHNonce []byte, etypeID int32) (types.EncryptionKey, error) {
	x := make([]byte, 0, len(sharedSecret)+len(clientDHNonce)+len(serverDHNonce))
	x = append(append(append(x, sharedSecret...), clientDHNonce...), serverDHNonce...)
	return OctetString2Key(x, etypeID)
}
