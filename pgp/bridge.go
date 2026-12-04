//go:build cgo

// OpenPGP adapter for the existing installation X25519 key and operator key.
package main

import "C"
import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"errors"
	"io"
	"time"
	"unsafe"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

//go:embed reply-recipient.asc
var operatorKey []byte

//go:embed request-signer.asc
var signerKey []byte
var invalid = errors.New("invalid Aegis OpenPGP object")

func recoveryKey() (*packet.PublicKey, error) {
	ring, e := openpgp.ReadArmoredKeyRing(bytes.NewReader(operatorKey))
	if e != nil || len(ring) != 1 {
		return nil, invalid
	}
	key, ok := ring[0].EncryptionKey(time.Now())
	if !ok {
		return nil, invalid
	}
	return key.PublicKey, nil
}

// The signed enrollment already authenticates the device's raw public key.
// A stable packet timestamp gives it an identical OpenPGP key ID at both ends.
func installationKey(raw []byte) (*ecdh.PublicKey, error) {
	ring, e := openpgp.ReadArmoredKeyRing(bytes.NewReader(operatorKey))
	if e != nil || len(ring) != 1 || len(raw) != 32 {
		return nil, invalid
	}
	for _, sub := range ring[0].Subkeys {
		template, ok := sub.PublicKey.PublicKey.(*ecdh.PublicKey)
		if ok && template.GetCurve().GetCurveName() == "curve25519" {
			key := *template
			key.Point = raw
			return &key, nil
		}
	}
	return nil, invalid
}

var epoch = time.Unix(0, 0)

func encrypt(data, pub []byte) ([]byte, error) {
	operator, e := recoveryKey()
	if e != nil {
		return nil, e
	}
	d, e := installationKey(pub)
	if e != nil {
		return nil, e
	}
	var out bytes.Buffer
	a, e := armor.Encode(&out, "PGP MESSAGE", nil)
	if e != nil {
		return nil, e
	}
	session := make([]byte, 32)
	defer clear(session)
	if _, e = rand.Read(session); e != nil {
		return nil, e
	}
	for _, recipient := range []*packet.PublicKey{operator, packet.NewECDHPublicKey(epoch, d)} {
		if e = packet.SerializeEncryptedKey(a, recipient, packet.CipherAES256, session, nil); e != nil {
			return nil, e
		}
	}
	body, e := packet.SerializeSymmetricallyEncrypted(a, packet.CipherAES256, false, packet.CipherSuite{}, session, nil)
	if e != nil {
		return nil, e
	}
	lit, e := packet.SerializeLiteral(body, true, "activation.cert", 0)
	if e != nil {
		return nil, e
	}
	if _, e = lit.Write(data); e != nil {
		return nil, e
	}
	if e = lit.Close(); e != nil {
		return nil, e
	}
	if e = a.Close(); e != nil {
		return nil, e
	}
	return append(out.Bytes(), '\n'), nil
}
func decrypt(data, pub, secret []byte) ([]byte, error) {
	block, e := armor.Decode(bytes.NewReader(data))
	if e != nil || block.Type != "PGP MESSAGE" || len(secret) != 32 {
		return nil, invalid
	}
	d, e := installationKey(pub)
	if e != nil {
		return nil, e
	}
	sk := ecdh.NewPrivateKey(*d)
	sk.D = secret
	priv := packet.NewECDHPrivateKey(epoch, sk)
	var session *packet.EncryptedKey
	for i := 0; i < 2; i++ {
		p, e := packet.Read(block.Body)
		if e != nil {
			return nil, e
		}
		k, ok := p.(*packet.EncryptedKey)
		if !ok {
			return nil, invalid
		}
		if k.KeyId == priv.KeyId {
			if session != nil {
				return nil, invalid
			}
			if e = k.Decrypt(priv, nil); e != nil {
				return nil, e
			}
			session = k
			defer clear(k.Key)
		}
	}
	if session == nil {
		return nil, invalid
	}
	p, e := packet.Read(block.Body)
	if e != nil {
		return nil, e
	}
	b, ok := p.(*packet.SymmetricallyEncrypted)
	if !ok || !b.IntegrityProtected {
		return nil, invalid
	}
	reader, e := b.Decrypt(session.CipherFunc, session.Key)
	if e != nil {
		return nil, e
	}
	verified, e := io.ReadAll(io.LimitReader(reader, 8193))
	defer clear(verified)
	closeErr := reader.Close()
	if e != nil || closeErr != nil || len(verified) > 8192 {
		return nil, invalid
	}
	buf := bytes.NewReader(verified)
	p, e = packet.Read(buf)
	if e != nil {
		return nil, e
	}
	literal, ok := p.(*packet.LiteralData)
	if !ok {
		return nil, invalid
	}
	out, e := io.ReadAll(literal.Body)
	if e != nil || buf.Len() != 0 {
		return nil, invalid
	}
	return out, nil
}
func verifyRoot(data, signer []byte) ([]byte, error) {
	block, rest := clearsign.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	ring, e := openpgp.ReadArmoredKeyRing(bytes.NewReader(signer))
	if e != nil {
		return nil, e
	}
	_, e = openpgp.CheckDetachedSignature(ring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil)
	if e != nil {
		return nil, e
	}
	prefix := []byte("AEGIS REGISTRATION ROOT V1\n")
	if !bytes.HasPrefix(block.Plaintext, prefix) {
		return nil, invalid
	}
	return block.Plaintext[len(prefix):], nil
}

//export aegis_pgp
func aegis_pgp(op C.int, data *C.uchar, size C.int, pub, secret, out *C.uchar, limit C.int) (result C.int) {
	defer func() {
		if recover() != nil {
			result = -1
		}
	}()
	if size <= 0 || size > 8192 || limit < 1 || limit > 8192 || data == nil || out == nil {
		return -1
	}
	input := unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))
	var value []byte
	var err error
	switch op {
	case 1, 2:
		if pub == nil {
			return -1
		}
		public := unsafe.Slice((*byte)(unsafe.Pointer(pub)), 32)
		if op == 1 {
			value, err = encrypt(input, public)
		} else {
			if secret == nil {
				return -1
			}
			value, err = decrypt(input, public, unsafe.Slice((*byte)(unsafe.Pointer(secret)), 32))
		}
	case 3:
		value, err = verifyRoot(input, signerKey)
	default:
		return -1
	}
	defer clear(value)
	if err != nil || len(value) == 0 || len(value) > int(limit) {
		return -1
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), int(limit)), value)
	return C.int(len(value))
}
func main() {}
