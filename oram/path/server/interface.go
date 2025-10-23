package server

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"net"
	"time"

	"github.com/consensys/gnark/backend/groth16"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/requests"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
)

type ServerInterface interface {
	GetPM(resets int) ([]mycrypto.ElGamalCiphertext, []byte, int, error)
	Read(leaf int) ([]oram_utils.PathBlock, []oram_utils.PathBlock, error)
	Write(path []oram_utils.PathBlock, stash []oram_utils.PathBlock, pmUpdate mycrypto.ElGamalCiphertext, proof *groth16.Proof) error

	//Owner only operations
	End() error // Close the server connection

	IsClosed() bool       // Check if the server connection is closed
	NewConnection() error // Create a new connection to the server
}

type NetworkServer struct {
	addr string

	conn    net.Conn // Connection to the server
	encoder *gob.Encoder
	decoder *gob.Decoder
}

func NewNetworkServer(addr string) *NetworkServer {
	netServer := &NetworkServer{
		addr: addr,
	}
	return netServer
}

func (c *NetworkServer) NewConnection() error {
	if c.conn != nil {
		return fmt.Errorf("connection already exists")
	}
	conn, err := net.Dial("tcp", c.addr)
	if err != nil {
		return fmt.Errorf("error connecting to server: %w", err)
	}
	c.conn = conn
	c.encoder = gob.NewEncoder(conn)
	c.decoder = gob.NewDecoder(conn)
	fmt.Printf("Connected to server at %s\n", c.addr)
	return nil
}

func (c *NetworkServer) IsClosed() bool {
	if c.conn == nil || c.encoder == nil || c.decoder == nil {
		return true
	}
	return false
}

func (c *NetworkServer) End() error {
	if c.conn != nil {
		fmt.Println("Ending server connection")
		return c.Close()
	}

	return fmt.Errorf("connection already closed")
}

func (c *NetworkServer) Close() error {
	if c.conn != nil {
		if err := c.conn.Close(); err != nil {
			return fmt.Errorf("error closing connection: %w", err)
		}
		c.conn = nil
		c.encoder = nil
		c.decoder = nil
		return nil
	}
	return fmt.Errorf("connection already closed")
}

func (c *NetworkServer) GetPM(resets int) ([]mycrypto.ElGamalCiphertext, []byte, int, error) {
	defer utils.LogTime(time.Now(), "client_online_get_pm", "Round-trip time taken to get position map from server")
	if c.IsClosed() {
		if err := c.NewConnection(); err != nil {
			return nil, nil, 0, fmt.Errorf("error establishing connection: %w", err)
		}
	}
	req := &requests.Request{
		Type: "GetPM",
	}
	payload, err := requests.EncodePayload(resets)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("error encoding get pm payload: %w", err)
	}
	req.Payload = payload
	if err := c.encoder.Encode(req); err != nil {
		return nil, nil, 0, err
	}
	var resp requests.Response
	if err := c.decoder.Decode(&resp); err != nil {
		return nil, nil, 0, err
	}
	defer utils.LogBytes("pm_response_size", len(resp.Payload), "Size of position map response payload in bytes")
	if !resp.Success {
		return nil, nil, 0, fmt.Errorf("error getting updates: %s", resp.Error)
	}

	var pmMsg requests.PM
	if err := requests.DecodePayload(resp.Payload, &pmMsg); err != nil {
		return nil, nil, 0, fmt.Errorf("error decoding updates: %w", err)
	}

	return pmMsg.PM, pmMsg.Nonce, pmMsg.Resets, nil
}

func (c *NetworkServer) Read(leaf int) ([]oram_utils.PathBlock, []oram_utils.PathBlock, error) {
	defer utils.LogTime(time.Now(), "client_online_read", fmt.Sprintf("Round-trip time taken to read path for leaf %d from server", leaf))
	req := &requests.Request{
		Type: "Read",
	}

	if payload, err := requests.EncodePayload(leaf); err != nil {
		return nil, nil, fmt.Errorf("error encoding read payload: %w", err)
	} else {
		req.Payload = payload
	}

	if err := c.encoder.Encode(req); err != nil {
		return nil, nil, err
	}
	var resp requests.Response
	if err := c.decoder.Decode(&resp); err != nil {
		return nil, nil, err
	}
	defer utils.LogBytes("read_response_size", len(resp.Payload), fmt.Sprintf("Size of read response payload for leaf %d in bytes", leaf))

	if !resp.Success {
		return nil, nil, fmt.Errorf("error reading: %s", resp.Error)
	}

	var pathStash requests.PathStash
	if err := requests.DecodePayload(resp.Payload, &pathStash); err != nil {
		return nil, nil, fmt.Errorf("error decoding read response: %w", err)
	}

	return pathStash.Path, pathStash.Stash, nil
}

func (c *NetworkServer) Write(path []oram_utils.PathBlock, stash []oram_utils.PathBlock, pmUpdate mycrypto.ElGamalCiphertext, proof *groth16.Proof) error {
	defer utils.LogTime(time.Now(), "client_online_write", "Round-trip time taken to write path and stash to server")
	req := &requests.Request{

		Type: "Write",
	}
	buf := new(bytes.Buffer)
	if proof != nil {
		_, err := (*proof).WriteTo(buf)
		if err != nil {
			return fmt.Errorf("error marshaling proof: %w", err)
		}
	} else {
		buf.Write([]byte{})
	}
	payload := requests.DBUpdate{
		PathStash: requests.PathStash{
			Path:  path,
			Stash: stash,
		},
		Proof:    buf.Bytes(),
		PMupdate: pmUpdate,
	}
	payloadBytes, err := requests.EncodePayload(payload)
	if err != nil {
		return fmt.Errorf("error encoding write payload: %w", err)
	}
	req.Payload = payloadBytes
	utils.LogBytes("write_request_size", len(req.Payload), "Size of write request payload in bytes")

	if err := c.encoder.Encode(req); err != nil {
		return fmt.Errorf("error sending write request: %w", err)
	}

	var resp requests.Response
	if err := c.decoder.Decode(&resp); err != nil {
		return fmt.Errorf("error decoding write response: %w", err)
	}
	if !resp.Success {
		return fmt.Errorf("error writing: %s", resp.Error)
	}
	return nil
}
