package cryptobox

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"
)

func TestTrainingKeyExchangeFingerprint(t *testing.T) {
	// Fingerprint of the independently supplied training recipient's SPKI DER.
	const expected = "cf2f87fbeadf590bc9aea6d5966b8de526e85a30d775c9b666a899ef7ba1c8cc"
	for _, item := range []struct {
		name  string
		match bool
	}{{"recipient", true}, {"other", false}} {
		t.Run(item.name, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + item.name + ".pem")
			if err != nil {
				t.Fatal(err)
			}
			p, _ := pem.Decode(b)
			if p == nil || p.Type != "PUBLIC KEY" {
				t.Fatal("invalid training public key")
			}
			if _, err = x509.ParsePKIXPublicKey(p.Bytes); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(p.Bytes)
			if (hex.EncodeToString(digest[:]) == expected) != item.match {
				t.Fatal("recipient fingerprint decision mismatch")
			}
		})
	}
}
