// Generates disposable integration-test credentials in the specified test directory.
package main

import (
	"fmt"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"os"
	"path/filepath"
)

func main() {
	e, err := openpgp.NewEntity("Aegis loopback", "", "test@example.invalid", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519})
	if err != nil {
		panic(err)
	}
	for _, p := range []struct{ name, kind string }{{"test.pub", "PGP PUBLIC KEY BLOCK"}, {"test.sec", "PGP PRIVATE KEY BLOCK"}} {
		f, err := os.OpenFile(filepath.Join(os.Args[1], p.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			panic(err)
		}
		w, err := armor.Encode(f, p.kind, nil)
		if err != nil {
			panic(err)
		}
		if p.name == "test.pub" {
			err = e.Serialize(w)
		} else {
			err = e.SerializePrivate(w, nil)
		}
		if err != nil {
			panic(err)
		}
		if err = w.Close(); err != nil {
			panic(err)
		}
		if err = f.Close(); err != nil {
			panic(err)
		}
	}
	fmt.Printf("%X", e.PrimaryKey.Fingerprint)
}
