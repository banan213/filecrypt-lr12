package cryptobox

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"
)

var once sync.Once
var testPublic, testPrivate, wrongPrivate []byte

func fixtures(t *testing.T) {
	t.Helper()
	once.Do(func() {
		for i := 0; i < 2; i++ {
			k, e := rsa.GenerateKey(rand.Reader, 2048)
			if e != nil {
				panic(e)
			}
			pr, e := x509.MarshalPKCS8PrivateKey(k)
			if e != nil {
				panic(e)
			}
			priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pr})
			if i == 0 {
				pu, e := x509.MarshalPKIXPublicKey(&k.PublicKey)
				if e != nil {
					panic(e)
				}
				testPublic = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pu})
				testPrivate = priv
			} else {
				wrongPrivate = priv
			}
		}
	})
}
func TestRoundTrip(t *testing.T) {
	fixtures(t)
	for name, b := range map[string][]byte{"empty": {}, "text": []byte("Навчальний файл\n"), "binary": {0, 1, 255, 128, 0}, "limit": bytes.Repeat([]byte{0xA5}, MaxFile)} {
		t.Run(name, func(t *testing.T) {
			enc, e := Encrypt(b, testPublic)
			if e != nil {
				t.Fatal(e)
			}
			dec, e := Decrypt(enc, testPrivate)
			if e != nil || !bytes.Equal(b, dec) {
				t.Fatalf("roundtrip mismatch: %v", e)
			}
			if len(enc) != len(b)+292 {
				t.Fatalf("wrong RSA-2048 format size: %d", len(enc))
			}
		})
	}
}
func TestTamperAndWrongKey(t *testing.T) {
	fixtures(t)
	b, e := Encrypt([]byte("not a real secret"), testPublic)
	if e != nil {
		t.Fatal(e)
	}
	for _, offset := range []int{0, 4, 5, 6, 8, 20, 276, len(b) - 1} {
		t.Run(string(rune('A'+offset%26)), func(t *testing.T) {
			c := bytes.Clone(b)
			c[offset] ^= 1
			p, e := Decrypt(c, testPrivate)
			if e == nil || len(p) != 0 {
				t.Fatal("modified data released")
			}
		})
	}
	for _, c := range [][]byte{nil, b[:10], b[:len(b)-1], append(bytes.Clone(b), 0)} {
		if p, e := Decrypt(c, testPrivate); e == nil || len(p) != 0 {
			t.Fatal("malformed accepted")
		}
	}
	if p, e := Decrypt(b, wrongPrivate); e == nil || len(p) != 0 {
		t.Fatal("wrong key accepted")
	}
}
func TestFreshnessAndInput(t *testing.T) {
	fixtures(t)
	a, e := Encrypt(nil, testPublic)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Encrypt(nil, testPublic)
	if e != nil || bytes.Equal(a, b) {
		t.Fatal("freshness failure")
	}
	for _, k := range [][]byte{nil, testPrivate, append(bytes.Clone(testPublic), []byte("extra")...), bytes.Repeat([]byte("x"), 16385)} {
		if _, e := Encrypt(nil, k); e == nil {
			t.Fatal("bad key accepted")
		}
	}
	if _, e := Encrypt(make([]byte, MaxFile+1), testPublic); e == nil {
		t.Fatal("oversize accepted")
	}
}
func TestGenerateStandardPEM(t *testing.T) {
	k, e := Generate()
	if e != nil {
		t.Fatal(e)
	}
	p, e := public([]byte(k.Public))
	if e != nil || p.N.BitLen() != 3072 {
		t.Fatal("public format")
	}
	pr, e := private([]byte(k.Private))
	if e != nil || pr.N.Cmp(p.N) != 0 {
		t.Fatal("private format")
	}
}
func FuzzDecrypt(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("L09F\x01\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxContainer+1 {
			t.Skip()
		}
		_, _ = Decrypt(b, nil)
	})
}
