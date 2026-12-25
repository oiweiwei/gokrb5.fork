package pkinit

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMODPGroups(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		g    *DomainParameters
		bits int
	}{
		{"group 2", MODPGroup2, 1024},
		{"group 14", MODPGroup14, 2048},
	} {
		assert.Equal(t, tc.bits, tc.g.P.BitLen(), tc.name)
		assert.True(t, tc.g.P.ProbablyPrime(20), "%s p prime", tc.name)
		assert.True(t, tc.g.Q.ProbablyPrime(20), "%s q prime", tc.name)
		assert.Equal(t, 0, new(big.Int).Exp(tc.g.G, tc.g.Q, tc.g.P).Cmp(big.NewInt(1)), "%s g has order q", tc.name)
	}
	assert.False(t, MODPGroup2.Equal(MODPGroup14))
}

func TestDHAgreement(t *testing.T) {
	t.Parallel()
	for _, g := range []*DomainParameters{MODPGroup2, MODPGroup14} {
		client, err := GenerateDHKey(nil, g)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := client.SubjectPublicKeyInfo()
		if err != nil {
			t.Fatal(err)
		}
		// The acceptor side: parse the AuthPack clientPublicValue and answer.
		params, y, err := ParseDHSubjectPublicKeyInfo(spki)
		if err != nil {
			t.Fatal(err)
		}
		assert.True(t, params.Equal(g), "parameters round trip")
		assert.Equal(t, 0, y.Cmp(client.Y))
		server, err := GenerateDHKey(nil, params)
		if err != nil {
			t.Fatal(err)
		}
		zs, err := server.SharedSecret(y)
		if err != nil {
			t.Fatal(err)
		}
		pv, err := server.PublicValue()
		if err != nil {
			t.Fatal(err)
		}
		ys, err := ParseDHPublicValue(pv)
		if err != nil {
			t.Fatal(err)
		}
		zc, err := client.SharedSecret(ys)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, zs, zc, "shared secret")
		assert.Equal(t, g.P.BitLen()/8, len(zc), "padded to the size of p")
	}
}

func TestDHSharedSecret_padding(t *testing.T) {
	t.Parallel()
	// x = 1: Z = peer, so a small peer value shows the left padding.
	k := &DHPrivateKey{Params: MODPGroup2, X: big.NewInt(1)}
	z, err := k.SharedSecret(big.NewInt(0x1234))
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 128, len(z))
	assert.Equal(t, []byte{0x12, 0x34}, z[126:])
	assert.Equal(t, make([]byte, 126), z[:126])
}

func TestDHSharedSecret_range(t *testing.T) {
	t.Parallel()
	k, err := GenerateDHKey(nil, MODPGroup2)
	if err != nil {
		t.Fatal(err)
	}
	pm1 := new(big.Int).Sub(MODPGroup2.P, big.NewInt(1))
	for _, y := range []*big.Int{nil, big.NewInt(0), big.NewInt(1), pm1, MODPGroup2.P} {
		_, err := k.SharedSecret(y)
		assert.Error(t, err, "peer %v", y)
	}
}

func TestParseDHSubjectPublicKeyInfo_negative(t *testing.T) {
	t.Parallel()
	k, _ := GenerateDHKey(nil, MODPGroup2)
	spki, _ := k.SubjectPublicKeyInfo()
	bad := spki
	bad.Algorithm.Algorithm = OIDRSAEncryption
	_, _, err := ParseDHSubjectPublicKeyInfo(bad)
	assert.Error(t, err, "wrong OID")
	bad = spki
	bad.Algorithm.Parameters.FullBytes = []byte{0x05, 0x00}
	_, _, err = ParseDHSubjectPublicKeyInfo(bad)
	assert.Error(t, err, "params not DomainParameters")
	bad = spki
	bad.PublicKey.Bytes = []byte{0x04, 0x01, 0x00}
	_, _, err = ParseDHSubjectPublicKeyInfo(bad)
	assert.Error(t, err, "public value not an INTEGER")
}
