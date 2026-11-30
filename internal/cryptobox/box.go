// Package cryptobox implements the version-1 educational hybrid file format.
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
	"errors"
)

const MaxFile = 20 * 1024 * 1024
const MaxContainer = MaxFile + 548 // 8 header + 12 nonce + 512 RSA + 16 tag.
const Scheme = "RSA-OAEP-SHA256 + AES-256-GCM"

var ErrInput = errors.New("некоректні дані, ключ або пошкоджений контейнер")
var label = []byte("Lab09-FileCrypt-v1")

type KeyPair struct {
	Public  string `json:"public"`
	Private string `json:"private"`
	Scheme  string `json:"scheme"`
}

func Generate() (KeyPair, error) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return KeyPair{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return KeyPair{}, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})), Scheme}, nil
}

func valid(k *rsa.PublicKey) bool {
	if k == nil || k.N == nil || k.E != 65537 {
		return false
	}
	b := k.N.BitLen()
	return b == 2048 || b == 3072 || b == 4096
}
func block(data []byte, typ string) (*pem.Block, error) {
	if len(data) > 16*1024 || !bytes.HasPrefix(data, []byte("-----BEGIN "+typ+"-----")) {
		return nil, ErrInput
	}
	p, rest := pem.Decode(data)
	if p == nil || p.Type != typ || len(p.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInput
	}
	return p, nil
}
func public(data []byte) (*rsa.PublicKey, error) {
	p, err := block(data, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(p.Bytes)
	if err != nil {
		return nil, ErrInput
	}
	r, ok := k.(*rsa.PublicKey)
	if !ok || !valid(r) {
		return nil, ErrInput
	}
	return r, nil
}
func private(data []byte) (*rsa.PrivateKey, error) {
	p, err := block(data, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, ErrInput
	}
	r, ok := k.(*rsa.PrivateKey)
	if !ok || !valid(&r.PublicKey) || r.Validate() != nil {
		return nil, ErrInput
	}
	return r, nil
}
func wipe(b []byte) { clear(b) } // Best effort only: Go/runtime copies are not guaranteed erased.

func Encrypt(data, pubPEM []byte) ([]byte, error) {
	if len(data) > MaxFile {
		return nil, ErrInput
	}
	pub, err := public(pubPEM)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	defer wipe(key)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, label)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 20+len(wrapped))
	copy(header, "L09F")
	header[4] = 1
	header[5] = 1
	binary.BigEndian.PutUint16(header[6:8], uint16(len(wrapped)))
	if _, err = rand.Read(header[8:20]); err != nil {
		return nil, err
	}
	copy(header[20:], wrapped)
	// The complete header is authenticated as AAD, including wrapped key and nonce.
	ciphertext := a.Seal(nil, header[8:20], data, header)
	return append(header, ciphertext...), nil
}
func Decrypt(data, privPEM []byte) ([]byte, error) {
	if len(data) < 20+256+16 || len(data) > MaxContainer || string(data[:4]) != "L09F" || data[4] != 1 || data[5] != 1 {
		return nil, ErrInput
	}
	n := int(binary.BigEndian.Uint16(data[6:8]))
	if n != 256 && n != 384 && n != 512 {
		return nil, ErrInput
	}
	off := 20 + n
	if len(data) < off+16 || len(data)-off-16 > MaxFile {
		return nil, ErrInput
	}
	priv, err := private(privPEM)
	if err != nil || priv.Size() != n {
		return nil, ErrInput
	}
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, data[20:off], label)
	if err != nil {
		return nil, ErrInput
	}
	defer wipe(key)
	if len(key) != 32 {
		return nil, ErrInput
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInput
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, ErrInput
	}
	plain, err := a.Open(nil, data[8:20], data[off:], data[:off])
	if err != nil {
		return nil, ErrInput
	}
	return plain, nil
}
