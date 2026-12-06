// CyperCare CKKS client: generates/holds the only secret key, encrypts the
// medical database/query, sends ciphertexts to the localhost evaluator,
// decrypts returned similarity scores, and computes Top-K locally.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/VEIL010/BlindMatchCore/internal/ckksnet"
	"github.com/tuneinsight/lattigo/v5/core/rlwe"
	"github.com/tuneinsight/lattigo/v5/he/hefloat"
)

type clientState struct {
	SessionID string   `json:"session_id"`
	Dimension int      `json:"dimension"`
	IDs       []string `json:"record_ids"`
}
type resultItem struct {
	Rank  int     `json:"rank"`
	ID    string  `json:"record_id"`
	Score float64 `json:"ckks_score"`
}
type searchReport struct {
	Dimension     int          `json:"dimension"`
	Records       int          `json:"records"`
	TopK          []resultItem `json:"top_k"`
	ReferenceTopK []string     `json:"reference_top_k,omitempty"`
	ExactOrder    *bool        `json:"top_k_exact_order,omitempty"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
func newID() (string, error) {
	b := make([]byte, 20)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func save(path string, data []byte, mode os.FileMode) error { return os.WriteFile(path, data, mode) }
func load(path string) ([]byte, error)                      { return os.ReadFile(path) }
func post(client *http.Client, base, route string, req, reply any) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequest(http.MethodPost, base+route, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("server %s: HTTP %d: %s", route, resp.StatusCode, string(data))
	}
	if err := json.Unmarshal(data, reply); err != nil {
		return fmt.Errorf("parse server response: %w", err)
	}
	return nil
}
func ordered(scores []float64) []int {
	ix := make([]int, len(scores))
	for i := range ix {
		ix[i] = i
	}
	sort.SliceStable(ix, func(i, j int) bool { return scores[ix[i]] > scores[ix[j]] })
	return ix
}
func setup(base, dataDir, stateDir string, dim int) error {
	if err := ckksnet.CheckDimension(dim); err != nil {
		return err
	}
	ids, err := ckksnet.ReadIDs(filepath.Join(dataDir, "ids.txt"))
	if err != nil {
		return err
	}
	db, err := ckksnet.ReadVectors(filepath.Join(dataDir, "database.csv"), dim)
	if err != nil {
		return err
	}
	if len(ids) != len(db) {
		return fmt.Errorf("ids (%d) != vectors (%d)", len(ids), len(db))
	}
	if len(db) > ckksnet.MaxRecords {
		return fmt.Errorf("MVP supports at most %d records (got %d). Use the sample dataset first", ckksnet.MaxRecords, len(db))
	}
	params, err := ckksnet.Parameters()
	if err != nil {
		return err
	}
	keygen := rlwe.NewKeyGenerator(params)
	var sk *rlwe.SecretKey
	var pk *rlwe.PublicKey
	if oldState, err := os.ReadFile(filepath.Join(stateDir, "session.json")); err == nil {
		var previous clientState
		if err := json.Unmarshal(oldState, &previous); err != nil {
			return err
		}
		if previous.Dimension != dim || len(previous.IDs) != len(ids) {
			return errors.New("existing client state describes a different dataset")
		}
		for i := range ids {
			if ids[i] != previous.IDs[i] {
				return fmt.Errorf("existing client state has different record ID at %d", i)
			}
		}
		oldSecret, err := os.ReadFile(filepath.Join(stateDir, "secret.key"))
		if err != nil {
			return err
		}
		oldPublic, err := os.ReadFile(filepath.Join(stateDir, "public.key"))
		if err != nil {
			return err
		}
		sk = new(rlwe.SecretKey)
		if err := sk.UnmarshalBinary(oldSecret); err != nil {
			return err
		}
		pk = new(rlwe.PublicKey)
		if err := pk.UnmarshalBinary(oldPublic); err != nil {
			return err
		}
		fmt.Println("Reusing existing CLIENT-ONLY keys to create a new server session")
	} else if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(filepath.Join(stateDir, "secret.key")); err == nil {
			return errors.New("secret.key exists but session.json is missing; refusing to overwrite key")
		}
		sk = keygen.GenSecretKeyNew()
		pk = keygen.GenPublicKeyNew(sk)
	} else {
		return err
	}
	blocks := ckksnet.NumBlocks(len(db), dim)
	rlk := keygen.GenRelinearizationKeyNew(sk)
	gks := keygen.GenGaloisKeysNew(ckksnet.GaloisElements(params, dim, blocks), sk)
	serializedRLK, err := rlk.MarshalBinary()
	if err != nil {
		return err
	}
	serializedGKs := make([][]byte, len(gks))
	for i, gk := range gks {
		serializedGKs[i], err = gk.MarshalBinary()
		if err != nil {
			return err
		}
	}
	sessionID, err := newID()
	if err != nil {
		return err
	}
	httpClient := &http.Client{Timeout: 3 * time.Minute}
	var ack ckksnet.Ack
	err = post(httpClient, base, "/v1/setup", ckksnet.SetupRequest{SessionID: sessionID, Dimension: dim, RecordCount: len(db), RelinearizationKey: serializedRLK, GaloisKeys: serializedGKs}, &ack)
	if err != nil {
		return fmt.Errorf("register evaluation keys: %w", err)
	}
	encoder := hefloat.NewEncoder(params)
	encryptor := hefloat.NewEncryptor(params, pk)
	batchSize := ckksnet.BatchSize(dim)
	for block := 0; block < blocks; block++ {
		start := block * batchSize
		end := start + batchSize
		if end > len(db) {
			end = len(db)
		}
		cts, err := ckksnet.EncryptBlock(params, encoder, encryptor, db[start:end], dim)
		if err != nil {
			return err
		}
		binaryCts := make([][]byte, ckksnet.Parts)
		for half, ct := range cts {
			binaryCts[half], err = ckksnet.EncodeCiphertext(ct)
			if err != nil {
				return err
			}
		}
		err = post(httpClient, base, "/v1/enroll-block", ckksnet.BlockRequest{SessionID: sessionID, BlockIndex: block, Ciphertexts: binaryCts}, &ack)
		if err != nil {
			return fmt.Errorf("register encrypted DB block %d: %w", block, err)
		}
		fmt.Printf("encrypted DB block %d/%d uploaded\n", block+1, blocks)
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	private, err := sk.MarshalBinary()
	if err != nil {
		return err
	}
	public, err := pk.MarshalBinary()
	if err != nil {
		return err
	}
	state, err := json.MarshalIndent(clientState{SessionID: sessionID, Dimension: dim, IDs: ids}, "", "  ")
	if err != nil {
		return err
	}
	if err := save(filepath.Join(stateDir, "secret.key"), private, 0600); err != nil {
		return err
	}
	if err := save(filepath.Join(stateDir, "public.key"), public, 0600); err != nil {
		return err
	}
	if err := save(filepath.Join(stateDir, "session.json"), state, 0600); err != nil {
		return err
	}
	fmt.Printf("Enrollment complete: %d records, %dD, %d encrypted blocks\n", len(db), dim, blocks)
	fmt.Printf("Private key stored ONLY in client state: %s\n", filepath.Join(stateDir, "secret.key"))
	fmt.Printf("Session ends when the in-memory server process is stopped.\n")
	return nil
}
func search(base, stateDir, queryFile, referenceDir, output string, k int) error {
	content, err := load(filepath.Join(stateDir, "session.json"))
	if err != nil {
		return err
	}
	var state clientState
	if err := json.Unmarshal(content, &state); err != nil {
		return err
	}
	if err := ckksnet.CheckDimension(state.Dimension); err != nil {
		return err
	}
	if k < 1 || k > len(state.IDs) {
		return errors.New("invalid topk")
	}
	qs, err := ckksnet.ReadVectors(queryFile, state.Dimension)
	if err != nil {
		return err
	}
	if len(qs) != 1 {
		return fmt.Errorf("query file must contain exactly one row, got %d", len(qs))
	}
	params, err := ckksnet.Parameters()
	if err != nil {
		return err
	}
	rawSK, err := load(filepath.Join(stateDir, "secret.key"))
	if err != nil {
		return err
	}
	rawPK, err := load(filepath.Join(stateDir, "public.key"))
	if err != nil {
		return err
	}
	sk := new(rlwe.SecretKey)
	if err := sk.UnmarshalBinary(rawSK); err != nil {
		return err
	}
	pk := new(rlwe.PublicKey)
	if err := pk.UnmarshalBinary(rawPK); err != nil {
		return err
	}
	encoder := hefloat.NewEncoder(params)
	encryptor := hefloat.NewEncryptor(params, pk)
	decryptor := hefloat.NewDecryptor(params, sk)
	ct, err := ckksnet.EncryptQuery(params, encoder, encryptor, qs[0])
	if err != nil {
		return err
	}
	queryBinary, err := ckksnet.EncodeCiphertext(ct)
	if err != nil {
		return err
	}
	var response ckksnet.SearchResponse
	if err := post(&http.Client{Timeout: 3 * time.Minute}, base, "/v1/search", ckksnet.SearchRequest{SessionID: state.SessionID, Query: queryBinary}, &response); err != nil {
		return err
	}
	if response.Dimension != state.Dimension || response.RecordCount != len(state.IDs) {
		return errors.New("server metadata doesn't match locally enrolled data")
	}
	encrypted, err := ckksnet.DecodeCiphertext(response.Ciphertext)
	if err != nil {
		return err
	}
	slots := make([]float64, ckksnet.Slots)
	if err := encoder.Decode(decryptor.DecryptNew(encrypted), slots); err != nil {
		return err
	}
	scores := make([]float64, len(state.IDs))
	for i := range scores {
		scores[i] = slots[ckksnet.ScoreSlot(i, state.Dimension)]
		if math.IsNaN(scores[i]) || math.IsInf(scores[i], 0) {
			return errors.New("invalid decrypted score")
		}
	}
	order := ordered(scores)
	report := searchReport{Dimension: state.Dimension, Records: len(scores)}
	fmt.Printf("Client decrypted %d scores from server's encrypted result\n", len(scores))
	for i := 0; i < k; i++ {
		index := order[i]
		report.TopK = append(report.TopK, resultItem{Rank: i + 1, ID: state.IDs[index], Score: scores[index]})
		fmt.Printf("%2d  %-12s  CKKS %.8f\n", i+1, state.IDs[index], scores[index])
	}
	if referenceDir != "" {
		db, err := ckksnet.ReadVectors(filepath.Join(referenceDir, "database.csv"), state.Dimension)
		if err != nil {
			return err
		}
		if len(db) != len(scores) {
			return errors.New("reference DB size doesn't match encrypted dataset")
		}
		reference := make([]float64, len(db))
		for i, row := range db {
			for j, val := range row {
				reference[i] += qs[0][j] * val
			}
		}
		plainOrder := ordered(reference)
		equal := true
		for i := 0; i < k; i++ {
			report.ReferenceTopK = append(report.ReferenceTopK, state.IDs[plainOrder[i]])
			if order[i] != plainOrder[i] {
				equal = false
			}
		}
		report.ExactOrder = &equal
		fmt.Printf("Top-%d exact order vs plaintext reference: %t\n", k, equal)
	}
	if output != "" {
		if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
			return err
		}
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if err := save(output, b, 0600); err != nil {
			return err
		}
		fmt.Println("Report:", output)
	}
	return nil
}
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: ckks-client setup|search [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "setup":
		fs := flag.NewFlagSet("setup", flag.ExitOnError)
		base := fs.String("server", "http://127.0.0.1:8300", "loopback evaluation server")
		data := fs.String("data-dir", "data/heart", "database.csv, ids.txt")
		state := fs.String("state-dir", "data/client/heart", "client-only key and session storage (DO NOT COMMIT)")
		dim := fs.Int("dim", 32, "vector dimension (32 or 64)")
		must(fs.Parse(os.Args[2:]))
		if *base != "http://127.0.0.1:8300" {
			must(errors.New("MVP only supports the local HTTP server"))
		}
		must(setup(*base, *data, *state, *dim))
	case "search":
		fs := flag.NewFlagSet("search", flag.ExitOnError)
		base := fs.String("server", "http://127.0.0.1:8300", "loopback evaluation server")
		state := fs.String("state-dir", "data/client/heart", "client-only key and session storage")
		query := fs.String("query-file", "data/heart/query.csv", "one normalized 32D or 64D query row")
		reference := fs.String("verify-data-dir", "", "optional local plaintext verification (not sent to server)")
		topk := fs.Int("topk", 5, "number of matches")
		output := fs.String("output", "", "optional JSON report output")
		must(fs.Parse(os.Args[2:]))
		if *base != "http://127.0.0.1:8300" {
			must(errors.New("MVP only supports the local HTTP server"))
		}
		must(search(*base, *state, *query, *reference, *output, *topk))
	default:
		fmt.Fprintln(os.Stderr, "Usage: ckks-client setup|search [flags]")
		os.Exit(2)
	}
}
