// diabetes-network processes the FULL Diabetes dataset over the existing
// CKKS client/server protocol in <=8192-record batches. The secret key and
// plaintext CSV stay in this trusted LOCAL client; the evaluation server
// receives only evaluation keys and encrypted DB/query blocks.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/csv"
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
	"strconv"
	"strings"
	"time"

	"github.com/VEIL010/BlindMatchCore/internal/ckksnet"
	"github.com/tuneinsight/lattigo/v5/core/rlwe"
	"github.com/tuneinsight/lattigo/v5/he/hefloat"
)

const (
	dimension     = 64
	serverAddress = "http://127.0.0.1:8300"
)

type metadata struct {
	Dataset           string `json:"dataset"`
	RegisteredRecords int    `json:"registered_records"`
	PaddedDimension   int    `json:"padded_dimension"`
}

type scored struct {
	Rank     int     `json:"rank"`
	RecordID string  `json:"record_id"`
	Score    float64 `json:"score"`
	index    int
}

type batchMetric struct {
	Group             int     `json:"group"`
	Records           int     `json:"records"`
	StartIndex        int     `json:"start_index"`
	EncryptMS         float64 `json:"encrypt_ms"`
	ServerHEMS        float64 `json:"server_he_ms"`
	SetupRoundTripMS  float64 `json:"setup_round_trip_ms"`
	UploadRoundTripMS float64 `json:"upload_round_trip_ms"`
	SearchRoundTripMS float64 `json:"search_round_trip_ms"`
	DecryptMS         float64 `json:"decrypt_ms"`
	RequestBodyBytes  int     `json:"request_body_bytes"`
	ResponseBodyBytes int     `json:"response_body_bytes"`
}

type report struct {
	Dataset                string        `json:"dataset"`
	QueryIndex             int           `json:"query_index"`
	Dimension              int           `json:"dimension"`
	Records                int           `json:"records"`
	Groups                 int           `json:"groups"`
	MaxRecords             int           `json:"max_records"`
	TopK                   []scored      `json:"top_k"`
	PlaintextTopK          []scored      `json:"plaintext_top_k"`
	TopKExactOrder         bool          `json:"top_k_exact_order"`
	TopKOverlap            int           `json:"top_k_overlap"`
	MeanAbsoluteScoreError float64       `json:"mean_absolute_score_error"`
	MaxAbsoluteScoreError  float64       `json:"max_absolute_score_error"`
	TotalWallMS            float64       `json:"total_wall_ms"`
	Batches                []batchMetric `json:"batches"`
}

func rankLess(a, b scored) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.index < b.index
}
func pushTop(top []scored, item scored, k int) []scored {
	top = append(top, item)
	sort.Slice(top, func(i, j int) bool { return rankLess(top[i], top[j]) })
	if len(top) > k {
		top = top[:k]
	}
	return top
}
func dot(a, b []float64) float64 {
	out := 0.0
	for i, v := range a {
		out += v * b[i]
	}
	return out
}
func readRow(record []string, line int) ([]float64, error) {
	if len(record) != dimension {
		return nil, fmt.Errorf("database row %d: expected %d columns, found %d", line, dimension, len(record))
	}
	vector := make([]float64, dimension)
	norm := 0.0
	for i, s := range record {
		x, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil || math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, fmt.Errorf("database row %d column %d: invalid number", line, i+1)
		}
		vector[i] = x
		norm += x * x
	}
	if math.Abs(math.Sqrt(norm)-1) > 1e-6 {
		return nil, fmt.Errorf("database row %d: vector is not L2-normalized", line)
	}
	return vector, nil
}

// postJSON measures HTTP JSON BODY sizes, not headers or TCP/TLS overhead.
func postJSON(client *http.Client, route string, payload, out any) (int, int, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, serverAddress+route, bytes.NewReader(b))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return len(b), 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return len(b), 0, err
	}
	if resp.StatusCode != 200 {
		return len(b), len(body), fmt.Errorf("%s: HTTP %d: %s", route, resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return len(b), len(body), fmt.Errorf("decode %s: %w", route, err)
	}
	return len(b), len(body), nil
}
func sessionID() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

type engine struct {
	params             hefloat.Parameters
	keygen             *rlwe.KeyGenerator
	sk                 *rlwe.SecretKey
	encoder            *hefloat.Encoder
	encryptor          *rlwe.Encryptor
	decryptor          *rlwe.Decryptor
	rlk                []byte
	galoisByBlockCount map[int][][]byte
	client             *http.Client
	query              []float64
}

func newEngine(query []float64) (*engine, error) {
	params, err := ckksnet.Parameters()
	if err != nil {
		return nil, err
	}
	keygen := rlwe.NewKeyGenerator(params)
	sk := keygen.GenSecretKeyNew()
	pk := keygen.GenPublicKeyNew(sk)
	rlk, err := keygen.GenRelinearizationKeyNew(sk).MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &engine{
		params: params, keygen: keygen, sk: sk,
		encoder:   hefloat.NewEncoder(params),
		encryptor: hefloat.NewEncryptor(params, pk),
		decryptor: hefloat.NewDecryptor(params, sk),
		rlk:       rlk, galoisByBlockCount: make(map[int][][]byte),
		client: &http.Client{Timeout: 20 * time.Minute}, query: query,
	}, nil
}
func (e *engine) keysFor(blocks int) ([][]byte, error) {
	if found, ok := e.galoisByBlockCount[blocks]; ok {
		return found, nil
	}
	keys := e.keygen.GenGaloisKeysNew(ckksnet.GaloisElements(e.params, dimension, blocks), e.sk)
	encoded := make([][]byte, len(keys))
	for i, k := range keys {
		b, err := k.MarshalBinary()
		if err != nil {
			return nil, err
		}
		encoded[i] = b
	}
	e.galoisByBlockCount[blocks] = encoded
	return encoded, nil
}

// processBatch holds at most 8192 plaintext vectors and releases its encrypted
// server session on both successful completion and most errors. No key leaves
// the local process, and no full 101746-row encrypted DB is retained on server.
func (e *engine) processBatch(group int, start int, db [][]float64) (scores []float64, m batchMetric, retErr error) {
	m = batchMetric{Group: group, Records: len(db), StartIndex: start}
	id, err := sessionID()
	if err != nil {
		return nil, m, err
	}
	blocks := ckksnet.NumBlocks(len(db), dimension)
	gks, err := e.keysFor(blocks)
	if err != nil {
		return nil, m, err
	}
	setup := ckksnet.SetupRequest{SessionID: id, Dimension: dimension, RecordCount: len(db), RelinearizationKey: e.rlk, GaloisKeys: gks}
	var ack ckksnet.Ack
	t := time.Now()
	requestBytes, responseBytes, err := postJSON(e.client, "/v1/setup", setup, &ack)
	m.SetupRoundTripMS = elapsedMS(t)
	m.RequestBodyBytes += requestBytes
	m.ResponseBodyBytes += responseBytes
	if err != nil {
		return nil, m, fmt.Errorf("group %d setup: %w", group, err)
	}
	defer func() {
		var deleted ckksnet.Ack
		_, _, releaseErr := postJSON(e.client, "/v1/release", struct {
			SessionID string `json:"session_id"`
		}{id}, &deleted)
		if releaseErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("group %d release: %w", group, releaseErr))
		}
	}()

	for block := 0; block < blocks; block++ {
		left := block * ckksnet.BatchSize(dimension)
		right := left + ckksnet.BatchSize(dimension)
		if right > len(db) {
			right = len(db)
		}
		t = time.Now()
		ciphertexts, err := ckksnet.EncryptBlock(e.params, e.encoder, e.encryptor, db[left:right], dimension)
		if err != nil {
			return nil, m, fmt.Errorf("encrypt block %d: %w", block, err)
		}
		encoded := make([][]byte, len(ciphertexts))
		for half, ct := range ciphertexts {
			encoded[half], err = ckksnet.EncodeCiphertext(ct)
			if err != nil {
				return nil, m, err
			}
		}
		m.EncryptMS += elapsedMS(t)
		t = time.Now()
		a, b, err := postJSON(e.client, "/v1/enroll-block", ckksnet.BlockRequest{SessionID: id, BlockIndex: block, Ciphertexts: encoded}, &ack)
		m.UploadRoundTripMS += elapsedMS(t)
		m.RequestBodyBytes += a
		m.ResponseBodyBytes += b
		if err != nil {
			return nil, m, fmt.Errorf("upload group %d block %d: %w", group, block, err)
		}
	}
	t = time.Now()
	encryptedQ, err := ckksnet.EncryptQuery(e.params, e.encoder, e.encryptor, e.query)
	if err != nil {
		return nil, m, err
	}
	queryBytes, err := ckksnet.EncodeCiphertext(encryptedQ)
	if err != nil {
		return nil, m, err
	}
	m.EncryptMS += elapsedMS(t)

	var search ckksnet.SearchResponse
	t = time.Now()
	a, b, err := postJSON(e.client, "/v1/search", ckksnet.SearchRequest{SessionID: id, Query: queryBytes}, &search)
	m.SearchRoundTripMS = elapsedMS(t)
	m.RequestBodyBytes += a
	m.ResponseBodyBytes += b
	if err != nil {
		return nil, m, fmt.Errorf("search group %d: %w", group, err)
	}
	if search.RecordCount != len(db) || search.Dimension != dimension {
		return nil, m, fmt.Errorf("group %d: server returned mismatched record count/dimension", group)
	}
	m.ServerHEMS = search.ElapsedMS

	t = time.Now()
	ct, err := ckksnet.DecodeCiphertext(search.Ciphertext)
	if err != nil {
		return nil, m, err
	}
	slots := make([]float64, ckksnet.Slots)
	if err := e.encoder.Decode(e.decryptor.DecryptNew(ct), slots); err != nil {
		return nil, m, err
	}
	scores = make([]float64, len(db))
	for i := range db {
		x := slots[ckksnet.ScoreSlot(i, dimension)]
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, m, fmt.Errorf("group %d: invalid decrypted score at %d", group, i)
		}
		scores[i] = x
	}
	m.DecryptMS = elapsedMS(t)
	return scores, m, nil
}
func elapsedMS(s time.Time) float64 { return float64(time.Since(s).Microseconds()) / 1000 }

// loadQuery supports both reproducible offline query indices and an arbitrary
// UI-provided 64D L2-normalized query, without recording the query on disk
// outside the caller's private temporary directory.
func loadQuery(pipelineDir, queryFile string, queryIndex int) ([]float64, error) {
	if queryFile != "" {
		if queryIndex != 0 {
			return nil, errors.New("-query-index cannot be combined with -query-file")
		}
		rows, err := ckksnet.ReadVectors(queryFile, dimension)
		if err != nil {
			return nil, err
		}
		if len(rows) != 1 {
			return nil, fmt.Errorf("-query-file must contain exactly one 64D query row (got %d)", len(rows))
		}
		return rows[0], nil
	}
	if queryIndex < 0 {
		return nil, errors.New("query-index >= 0 is required")
	}
	rows, err := ckksnet.ReadVectors(filepath.Join(pipelineDir, "query_vectors.csv"), dimension)
	if err != nil {
		return nil, err
	}
	if queryIndex >= len(rows) {
		return nil, fmt.Errorf("query-index %d outside 0..%d", queryIndex, len(rows)-1)
	}
	return rows[queryIndex], nil
}

func run(pipelineDir, queryFile string, queryIndex, topK, maxRecords int, output string) error {
	if queryIndex < 0 || topK < 1 || maxRecords < 0 {
		return errors.New("query-index >= 0, topk >= 1 and max-records >= 0 are required")
	}
	if topK > ckksnet.MaxRecords {
		return errors.New("topk must not exceed 8192")
	}
	metaRaw, err := os.ReadFile(filepath.Join(pipelineDir, "metadata.json"))
	if err != nil {
		return err
	}
	var meta metadata
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return err
	}
	if meta.Dataset != "diabetes" || meta.PaddedDimension != dimension {
		return fmt.Errorf("expected Diabetes 64D metadata, got %q %dD", meta.Dataset, meta.PaddedDimension)
	}
	if meta.RegisteredRecords <= 0 {
		return errors.New("invalid registered_records in metadata")
	}
	if maxRecords > meta.RegisteredRecords {
		return fmt.Errorf("max-records %d exceeds DB records %d", maxRecords, meta.RegisteredRecords)
	}
	if maxRecords > 0 && topK > maxRecords {
		return errors.New("topk exceeds max-records")
	}
	query, err := loadQuery(pipelineDir, queryFile, queryIndex)
	if err != nil {
		return err
	}
	dbFile, err := os.Open(filepath.Join(pipelineDir, "database_vectors.csv"))
	if err != nil {
		return err
	}
	defer dbFile.Close()
	idsFile, err := os.Open(filepath.Join(pipelineDir, "database_ids.csv"))
	if err != nil {
		return err
	}
	defer idsFile.Close()
	dbReader, idsReader := csv.NewReader(dbFile), csv.NewReader(idsFile)
	header, err := idsReader.Read()
	if err != nil {
		return err
	}
	if len(header) != 1 || header[0] != "record_id" {
		return errors.New("database_ids.csv must have a single record_id header")
	}
	e, err := newEngine(query)
	if err != nil {
		return err
	}
	startTime := time.Now()
	actualLimit := meta.RegisteredRecords
	if maxRecords > 0 {
		actualLimit = maxRecords
	}
	fmt.Printf("Diabetes 64D: %d DB records, query %d; processing %d records over localhost CKKS server\n", meta.RegisteredRecords, queryIndex, actualLimit)
	result := report{Dataset: "diabetes", QueryIndex: queryIndex, Dimension: dimension, MaxRecords: maxRecords}
	if queryFile != "" {
		result.QueryIndex = -1
	} // ad-hoc query, not a stored query index
	absErrorTotal := 0.0
	index := 0
	for index < actualLimit {
		batchSize := actualLimit - index
		if batchSize > ckksnet.MaxRecords {
			batchSize = ckksnet.MaxRecords
		}
		rows := make([][]float64, 0, batchSize)
		ids := make([]string, 0, batchSize)
		for i := 0; i < batchSize; i++ {
			row, err := dbReader.Read()
			if err != nil {
				return fmt.Errorf("reading database row %d: %w", index+i+1, err)
			}
			idRow, err := idsReader.Read()
			if err != nil {
				return fmt.Errorf("reading database id %d: %w", index+i+1, err)
			}
			if len(idRow) != 1 || strings.TrimSpace(idRow[0]) == "" {
				return fmt.Errorf("invalid record ID at row %d", index+i+1)
			}
			parsed, err := readRow(row, index+i+1)
			if err != nil {
				return err
			}
			rows = append(rows, parsed)
			ids = append(ids, idRow[0])
		}
		group := len(result.Batches) + 1
		scores, metrics, err := e.processBatch(group, index, rows)
		if err != nil {
			return err
		}
		for i, score := range scores {
			j := index + i
			result.TopK = pushTop(result.TopK, scored{RecordID: ids[i], Score: score, index: j}, topK)
			plain := dot(query, rows[i])
			result.PlaintextTopK = pushTop(result.PlaintextTopK, scored{RecordID: ids[i], Score: plain, index: j}, topK)
			delta := math.Abs(score - plain)
			absErrorTotal += delta
			if delta > result.MaxAbsoluteScoreError {
				result.MaxAbsoluteScoreError = delta
			}
		}
		index += len(rows)
		result.Batches = append(result.Batches, metrics)
		fmt.Printf("group %d complete: %d/%d rows, HE %.1f ms, network search %.1f ms\n", group, index, actualLimit, metrics.ServerHEMS, metrics.SearchRoundTripMS)
	}
	if maxRecords == 0 {
		_, dbErr := dbReader.Read()
		_, idErr := idsReader.Read()
		if !errors.Is(dbErr, io.EOF) || !errors.Is(idErr, io.EOF) {
			return errors.New("CSV contains extra rows, or database and IDs have mismatched lengths")
		}
	}
	result.Records = index
	result.Groups = len(result.Batches)
	result.TotalWallMS = elapsedMS(startTime)
	result.MeanAbsoluteScoreError = absErrorTotal / float64(index)
	overlap := make(map[string]bool, len(result.PlaintextTopK))
	for _, x := range result.PlaintextTopK {
		overlap[x.RecordID] = true
	}
	result.TopKExactOrder = true
	for i := range result.TopK {
		result.TopK[i].Rank = i + 1
		result.PlaintextTopK[i].Rank = i + 1
		if overlap[result.TopK[i].RecordID] {
			result.TopKOverlap++
		}
		if result.TopK[i].RecordID != result.PlaintextTopK[i].RecordID {
			result.TopKExactOrder = false
		}
		fmt.Printf("%d  %s  CKKS %.8f  | plaintext %s %.8f\n", i+1, result.TopK[i].RecordID, result.TopK[i].Score, result.PlaintextTopK[i].RecordID, result.PlaintextTopK[i].Score)
	}
	fmt.Printf("Top-%d: overlap=%d, exact order=%t; mean absolute error=%.8g; wall=%.1f ms\n", topK, result.TopKOverlap, result.TopKExactOrder, result.MeanAbsoluteScoreError, result.TotalWallMS)
	if output != "" {
		if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(output, encoded, 0600); err != nil {
			return err
		}
		fmt.Println("Report:", output)
	}
	return nil
}
func main() {
	pipeline := flag.String("pipeline-dir", filepath.Join(os.Getenv("HOME"), "CyperCare/preprocessing/data/processed/diabetes"), "Medical-Data-Pipeline Diabetes output (64D)")
	queryIndex := flag.Int("query-index", 0, "0-based index in query_vectors.csv")
	queryFile := flag.String("query-file", "", "one CSV row with an L2-normalized 64D query (for local web UI)")
	topK := flag.Int("topk", 5, "number of matches")
	maxRecords := flag.Int("max-records", 0, "0=full dataset; otherwise process first N records")
	output := flag.String("output", "data/diabetes/results/network_query_00.json", "JSON report path")
	flag.Parse()
	if err := run(*pipeline, *queryFile, *queryIndex, *topK, *maxRecords, *output); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
