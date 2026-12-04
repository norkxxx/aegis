// Mail gateway signer. Its private key is mounted at deployment, never at build time.
package main

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"io"
	"os"
	"strings"
)

func sign(mode, fingerprint, keyPath string) error {
	raw, e := os.ReadFile(keyPath)
	if e != nil {
		return e
	}
	defer clear(raw)
	keys, e := openpgp.ReadArmoredKeyRing(bytes.NewReader(raw))
	if e != nil || len(keys) != 1 || keys[0].PrivateKey == nil || !strings.EqualFold(hex.EncodeToString(keys[0].PrimaryKey.Fingerprint), fingerprint) {
		return errors.New("signer mismatch")
	}
	key := keys[0]
	if key.PrivateKey.Encrypted {
		pass, e := os.ReadFile(keyPath + ".pass")
		if e != nil {
			return e
		}
		defer clear(pass)
		if e = key.PrivateKey.Decrypt(bytes.TrimRight(pass, "\r\n")); e != nil {
			return e
		}
	}
	data, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	if e != nil || len(data) > 32768 {
		return errors.New("oversized signed data")
	}
	cfg := &packet.Config{DefaultHash: crypto.SHA256}
	switch mode {
	case "--detach-sign":
		return openpgp.ArmoredDetachSign(os.Stdout, key, bytes.NewReader(data), cfg)
	case "--clearsign":
		writer, e := clearsign.Encode(os.Stdout, key.PrivateKey, cfg)
		if e != nil {
			return e
		}
		if _, e = writer.Write(data); e != nil {
			return e
		}
		return writer.Close()
	}
	return errors.New("signing mode")
}
func main() {
	if len(os.Args) != 4 || sign(os.Args[1], os.Args[2], os.Args[3]) != nil {
		os.Stderr.WriteString("Aegis mail signing failed\n")
		os.Exit(1)
	}
}
