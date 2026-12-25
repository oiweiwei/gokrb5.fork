package pkinit

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/oiweiwei/gokrb5.fork/v9/krberror"
)

// OIDDHPublicNumber is the X9.42 dhpublicnumber algorithm: https://tools.ietf.org/html/rfc3279#section-2.3.3
var OIDDHPublicNumber = asn1.ObjectIdentifier{1, 2, 840, 10046, 2, 1}

// DomainParameters implements the X9.42 DomainParameters of RFC 3279 section 2.3.3 (order p, g, q).
type DomainParameters struct {
	P               *big.Int
	G               *big.Int
	Q               *big.Int
	J               *big.Int        `asn1:"optional"`
	ValidationParms ValidationParms `asn1:"optional"`
}

// ValidationParms implements the X9.42 ValidationParms of RFC 3279 section 2.3.3.
type ValidationParms struct {
	Seed        asn1.BitString
	PGenCounter int
}

// MODP groups PKINIT names (RFC 4556 section 3.2.3.1, Windows pku2u loads 2 and 14), q = (p-1)/2.
var (
	// MODPGroup2 is the 1024-bit Oakley group 2: https://tools.ietf.org/html/rfc2409#section-6.2
	MODPGroup2 = newMODPGroup("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF")
	// MODPGroup14 is the 2048-bit group 14: https://tools.ietf.org/html/rfc3526#section-3
	MODPGroup14 = newMODPGroup("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF")
)

func newMODPGroup(hexP string) *DomainParameters {
	p, _ := new(big.Int).SetString(hexP, 16)
	q := new(big.Int).Rsh(p, 1)
	return &DomainParameters{P: p, G: big.NewInt(2), Q: q}
}

// Equal reports whether p and o have the same p, g and q.
func (p *DomainParameters) Equal(o *DomainParameters) bool {
	return p != nil && o != nil && p.P != nil && o.P != nil && p.G != nil && o.G != nil && p.Q != nil && o.Q != nil &&
		p.P.Cmp(o.P) == 0 && p.G.Cmp(o.G) == 0 && p.Q.Cmp(o.Q) == 0
}

// AlgorithmIdentifier returns the dhpublicnumber AlgorithmIdentifier carrying p
// (the element type of TD-DH-PARAMETERS).
func (p *DomainParameters) AlgorithmIdentifier() (AlgorithmIdentifier, error) {
	b, err := asn1.Marshal(*p)
	if err != nil {
		return AlgorithmIdentifier{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling DH domain parameters")
	}
	return AlgorithmIdentifier{Algorithm: OIDDHPublicNumber, Parameters: asn1.RawValue{FullBytes: b}}, nil
}

// DHPrivateKey is a MODP Diffie-Hellman key pair.
type DHPrivateKey struct {
	Params *DomainParameters
	X      *big.Int
	Y      *big.Int
}

// GenerateDHKey returns a key pair in params with x uniform in [2, q-1];
// a nil rnd means crypto/rand.
func GenerateDHKey(rnd io.Reader, params *DomainParameters) (*DHPrivateKey, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	if params == nil || params.P == nil || params.G == nil || params.Q == nil {
		return nil, krberror.NewErrorf(krberror.KRBMsgError, "DH domain parameters incomplete")
	}
	x, err := rand.Int(rnd, new(big.Int).Sub(params.Q, big.NewInt(2)))
	if err != nil {
		return nil, krberror.Errorf(err, krberror.KRBMsgError, "error generating DH private value")
	}
	x.Add(x, big.NewInt(2))
	return &DHPrivateKey{Params: params, X: x, Y: new(big.Int).Exp(params.G, x, params.P)}, nil
}

// PublicValue returns y as the RFC 3279 BIT STRING (a DER INTEGER), the KDCDHKeyInfo subjectPublicKey.
func (k *DHPrivateKey) PublicValue() (asn1.BitString, error) {
	b, err := asn1.Marshal(k.Y)
	if err != nil {
		return asn1.BitString{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling DH public value")
	}
	return asn1.BitString{Bytes: b, BitLength: 8 * len(b)}, nil
}

// SubjectPublicKeyInfo returns the AuthPack clientPublicValue for the key.
func (k *DHPrivateKey) SubjectPublicKeyInfo() (SubjectPublicKeyInfo, error) {
	alg, err := k.Params.AlgorithmIdentifier()
	if err != nil {
		return SubjectPublicKeyInfo{}, err
	}
	pv, err := k.PublicValue()
	if err != nil {
		return SubjectPublicKeyInfo{}, err
	}
	return SubjectPublicKeyInfo{Algorithm: alg, PublicKey: pv}, nil
}

// SharedSecret returns DHSharedSecret = y^x mod p, left-padded to the size of p
// (RFC 4556 section 3.2.3.1); peer must lie in (1, p-1).
func (k *DHPrivateKey) SharedSecret(peer *big.Int) ([]byte, error) {
	p := k.Params.P
	if peer == nil || peer.Cmp(big.NewInt(1)) <= 0 || peer.Cmp(new(big.Int).Sub(p, big.NewInt(1))) >= 0 {
		return nil, krberror.NewErrorf(krberror.KRBMsgError, "DH peer public value out of range")
	}
	z := new(big.Int).Exp(peer, k.X, p)
	return z.FillBytes(make([]byte, (p.BitLen()+7)/8)), nil
}

// ParseDHPublicValue decodes an RFC 3279 DH public value BIT STRING.
func ParseDHPublicValue(bs asn1.BitString) (*big.Int, error) {
	y := new(big.Int)
	if bs.BitLength%8 != 0 {
		return nil, krberror.NewErrorf(krberror.EncodingError, "DH public value is not whole octets")
	}
	rest, err := asn1.Unmarshal(bs.Bytes, &y)
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "DH public value unmarshal error")
	}
	if len(rest) != 0 {
		return nil, krberror.NewErrorf(krberror.EncodingError, "trailing data after DH public value")
	}
	return y, nil
}

// ParseDHSubjectPublicKeyInfo decodes a dhpublicnumber SubjectPublicKeyInfo into its
// domain parameters and public value.
func ParseDHSubjectPublicKeyInfo(spki SubjectPublicKeyInfo) (*DomainParameters, *big.Int, error) {
	if !spki.Algorithm.Algorithm.Equal(OIDDHPublicNumber) {
		return nil, nil, krberror.NewErrorf(krberror.KRBMsgError, "public key algorithm %v is not dhpublicnumber", spki.Algorithm.Algorithm)
	}
	var params DomainParameters
	if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, nil, krberror.Errorf(err, krberror.EncodingError, "DH domain parameters unmarshal error")
	}
	if params.P == nil || params.G == nil || params.Q == nil {
		return nil, nil, krberror.Errorf(errors.New("p, g or q missing"), krberror.EncodingError, "DH domain parameters unmarshal error")
	}
	y, err := ParseDHPublicValue(spki.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return &params, y, nil
}
