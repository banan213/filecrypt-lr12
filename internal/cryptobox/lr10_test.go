package cryptobox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"testing"
)

// Read the documented v1 fields independently of Decrypt, including authentication of the header.
func TestContainerV1AgainstStandardLibrary(t *testing.T) {
	fixtures(t)
	secretBlock, _ := pem.Decode(testPrivate)
	parsed, err := x509.ParsePKCS8PrivateKey(secretBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	privateKey := parsed.(*rsa.PrivateKey)
	input := []byte{0x00, 0xfe, 0x10}
	var previousKey, previousNonce []byte
	for i := 0; i < 2; i++ {
		box, err := Encrypt(input, testPublic)
		if err != nil {
			t.Fatal(err)
		}
		if len(box) != len(input)+36+256 || string(box[:4]) != "L09F" || box[4] != 1 || box[5] != 1 || binary.BigEndian.Uint16(box[6:8]) != 256 {
			t.Fatal("v1 header")
		}
		nonce := box[8:20]
		wrapped := box[20:276]
		key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, wrapped, []byte("Lab09-FileCrypt-v1"))
		if err != nil || len(key) != 32 {
			t.Fatal("AES-256 key not recovered with OAEP-SHA256")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := gcm.Open(nil, nonce, box[276:], box[:276])
		if err != nil || !bytes.Equal(plain, input) {
			t.Fatal("v1 authentication or data mismatch")
		}
		if i > 0 && (bytes.Equal(key, previousKey) || bytes.Equal(nonce, previousNonce)) {
			t.Fatal("repeated key or nonce in sample")
		}
		previousKey = key
		previousNonce = nonce
	}
}
