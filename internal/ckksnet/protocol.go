package ckksnet

import (
	"fmt"
	"github.com/tuneinsight/lattigo/v5/core/rlwe"
)

type SetupRequest struct {
	SessionID          string   `json:"session_id"`
	Dimension          int      `json:"dimension"`
	RecordCount        int      `json:"record_count"`
	RelinearizationKey []byte   `json:"relinearization_key"`
	GaloisKeys         [][]byte `json:"galois_keys"`
}
type BlockRequest struct {
	SessionID   string   `json:"session_id"`
	BlockIndex  int      `json:"block_index"`
	Ciphertexts [][]byte `json:"ciphertexts"`
}
type SearchRequest struct {
	SessionID string `json:"session_id"`
	Query     []byte `json:"query"`
}
type SearchResponse struct {
	Ciphertext  []byte  `json:"ciphertext"`
	RecordCount int     `json:"record_count"`
	Dimension   int     `json:"dimension"`
	ElapsedMS   float64 `json:"elapsed_ms,omitempty"`
}
type Ack struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

func DecodeCiphertext(b []byte) (*rlwe.Ciphertext, error) {
	ct := new(rlwe.Ciphertext)
	if len(b) == 0 {
		return nil, fmt.Errorf("empty ciphertext")
	}
	if err := ct.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	return ct, nil
}
func EncodeCiphertext(ct *rlwe.Ciphertext) ([]byte, error) { return ct.MarshalBinary() }
