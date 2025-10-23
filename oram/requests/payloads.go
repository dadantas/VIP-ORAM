package requests

import (
	"bytes"
	"encoding/gob"

	"github.com/dadantas/go_proof/mycrypto"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
)

type PathStash struct {
	Path  []oram_utils.PathBlock // Path blocks for the ORAM tree
	Stash []oram_utils.PathBlock // Stash blocks for the ORAM tree
}

type PM struct {
	PM     []mycrypto.ElGamalCiphertext
	Resets int
	Nonce  []byte
}
type DBUpdate struct {
	Leaf      int                        // Leaf index in the ORAM tree
	PathStash PathStash                  // Path and stash blocks for the update
	PMupdate  mycrypto.ElGamalCiphertext // ElGamal ciphertext for the position map update
	Proof     []byte                     // Proof for the update
}

func Init() {
	gob.Register(PathStash{})
	gob.Register(PM{})
	gob.Register(DBUpdate{})
}

func EncodePayload(data any) ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	err := enc.Encode(data)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func DecodePayload(data []byte, out any) error {
	buf := bytes.NewBuffer(data)
	dec := gob.NewDecoder(buf)
	err := dec.Decode(out)
	if err != nil {
		return err
	}
	return nil
}
