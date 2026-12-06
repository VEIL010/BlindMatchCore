// CyperCare Blind-Match DIABETES 64D demonstration (non-commercial research only).
//
// Adapted algorithmic structure from hm-choi/blind-match, server/cluster1:
// CKKS packed encrypted query and encrypted database; HE-Cossim's rotate-add
// cosine reduction and ciphertext-ciphertext matching result compression.
//
// This is a SINGLE-PROCESS demo: the decryption key stays in this process,
// though it is never supplied to the evaluation engine. Before deployment,
// implement distinct client/server processes and remove secret keys from server.
//
// Original reference (CIKM 2024): https://github.com/hm-choi/blind-match
package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tuneinsight/lattigo/v5/core/rlwe"
	"github.com/tuneinsight/lattigo/v5/he/hefloat"
	"github.com/tuneinsight/lattigo/v5/ring"
)

const (
	dim       = 64
	logN      = 13
	slots     = 1 << logN
	parts     = 2              // paper's LOG_NUM_INPUT_CTXT=1 expansion
	subDim    = dim / parts    // 32 slots per split feature segment
	batchSize = slots / subDim // 256 records per compressed result block
)

type Hit struct {
	Rank          int     `json:"rank"`
	RecordID      string  `json:"record_id"`
	PlainScore    float64 `json:"plain_score"`
	HEApproxScore float64 `json:"ckks_score"`
	Error         float64 `json:"absolute_error"`
}

type Report struct {
	QueryIndex        int              `json:"query_index"`
	Groups            int              `json:"groups"`
	Algorithm         string           `json:"algorithm"`
	DatabaseEncrypted bool             `json:"database_encrypted"`
	QueryEncrypted    bool             `json:"query_encrypted"`
	DatabaseRecords   int              `json:"database_records"`
	BatchCiphertexts  int              `json:"database_ciphertexts"`
	MaxError          float64          `json:"max_absolute_error"`
	MeanError         float64          `json:"mean_absolute_error"`
	TopKExact         bool             `json:"top_k_exact_order"`
	PlainTopK         []string         `json:"plain_top_k_ids"`
	CKKSTopK          []Hit            `json:"ckks_top_k"`
	Milliseconds      map[string]int64 `json:"milliseconds"`
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func readVectors(path string) ([][]float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("empty file: %s", path)
	}
	out := make([][]float64, len(rows))
	for i, row := range rows {
		if len(row) != dim {
			return nil, fmt.Errorf("%s: row %d has %d columns; want %d", path, i+1, len(row), dim)
		}
		v := make([]float64, dim)
		var norm float64
		for j, s := range row {
			x, e := strconv.ParseFloat(strings.TrimSpace(s), 64)
			if e != nil || math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, fmt.Errorf("invalid entry row %d column %d", i+1, j+1)
			}
			v[j] = x
			norm += x * x
		}
		if math.Abs(math.Sqrt(norm)-1) > 1e-6 {
			return nil, fmt.Errorf("row %d is not L2-normalized (norm=%.8f)", i+1, math.Sqrt(norm))
		}
		out[i] = v
	}
	return out, nil
}

func readIDs(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(string(b))
	if len(ids) == 0 {
		return nil, errors.New("empty ids.txt")
	}
	return ids, nil
}

func cosine(q, d []float64) float64 {
	s := 0.0
	for i := range q {
		s += q[i] * d[i]
	}
	return s
}

func encryptSlots(encoder *hefloat.Encoder, encryptor *rlwe.Encryptor, params hefloat.Parameters, data []float64) *rlwe.Ciphertext {
	pt := hefloat.NewPlaintext(params, params.MaxLevel())
	check(encoder.Encode(data, pt))
	ct, err := encryptor.EncryptNew(pt)
	check(err)
	return ct
}

func makeGaloisElements(params hefloat.Parameters, numBlocks int) []uint64 {
	set := map[uint64]bool{}
	out := []uint64{}
	for _, step := range []int{1, 2, 4, 8, 16, -subDim, subDim} {
		el := params.GaloisElement(step)
		if !set[el] {
			out = append(out, el)
			set[el] = true
		}
	}
	// HE-C^3 score compression moves one score column per database block.
	for b := 1; b < numBlocks; b++ {
		el := params.GaloisElement(-b)
		if !set[el] {
			out = append(out, el)
			set[el] = true
		}
	}
	return out
}

// heCossim64 adapts the original HE_Cossim with LOG_NUM_INPUT_CTXT=1.
// Input Expansion (Algorithm 2): split the one query ciphertext into two
// half-vectors using masks and +/-32 rotations. HE-Cossim / CCM (Algorithm 1):
// compare with *encrypted* DB halves, sum each 32D product, mask one score per
// 32 slots, then compress ciphertext blocks with distinct column offsets.
func heCossim64(query *rlwe.Ciphertext, dbBlocks [][]*rlwe.Ciphertext, eval *hefloat.Evaluator) *rlwe.Ciphertext {
	// Split 64D query into two 32D repeated half-vectors inside CKKS.
	expanded := make([]*rlwe.Ciphertext, parts)
	for half := 0; half < parts; half++ {
		mask := make([]float64, slots)
		for row := 0; row < slots/dim; row++ {
			for j := 0; j < subDim; j++ {
				mask[row*dim+half*subDim+j] = 1
			}
		}
		ct, err := eval.MulRelinNew(query, mask)
		check(err)
		check(eval.Rescale(ct, ct))
		shift := subDim
		if half == 0 {
			shift = -subDim
		}
		shifted, err := eval.RotateNew(ct, shift)
		check(err)
		check(eval.Add(ct, shifted, ct))
		expanded[half] = ct
	}

	keep := make([]float64, slots)
	for i := 0; i < slots; i += subDim {
		keep[i] = 1
	}

	var result *rlwe.Ciphertext
	for block, encryptedHalves := range dbBlocks {
		var reduced *rlwe.Ciphertext
		for half := 0; half < parts; half++ {
			ct, err := eval.MulRelinNew(expanded[half], encryptedHalves[half])
			check(err)
			check(eval.Rescale(ct, ct))
			if reduced == nil {
				reduced = ct
			} else {
				check(eval.Add(reduced, ct, reduced))
			}
		}
		// Accumulate all 32 features into each record's first slot.
		for _, shift := range []int{1, 2, 4, 8, 16} {
			shifted, err := eval.RotateNew(reduced, shift)
			check(err)
			check(eval.Add(reduced, shifted, reduced))
		}
		check(eval.MulRelin(reduced, keep, reduced))
		if block != 0 {
			shifted, err := eval.RotateNew(reduced, -block)
			check(err)
			reduced = shifted
		}
		if result == nil {
			result = reduced
		} else {
			check(eval.Add(result, reduced, result))
		}
	}
	return result
}

func ordered(scores []float64) []int {
	ix := make([]int, len(scores))
	for i := range ix {
		ix[i] = i
	}
	sort.SliceStable(ix, func(i, j int) bool { return scores[ix[i]] > scores[ix[j]] })
	return ix
}

// readDiabetesIDs accepts the preprocessing pipeline's one-column CSV with header.
func readDiabetesIDs(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	if len(header) != 1 || strings.TrimSpace(header[0]) != "record_id" {
		return nil, fmt.Errorf("%s must contain exactly one record_id column", path)
	}
	ids := make([]string, 0, 102000)
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(row) != 1 || strings.TrimSpace(row[0]) == "" {
			return nil, fmt.Errorf("invalid database ID at row %d", len(ids)+2)
		}
		ids = append(ids, strings.TrimSpace(row[0]))
	}
	return ids, nil
}

func parseVector(row []string, label string, line int) ([]float64, error) {
	if len(row) != dim {
		return nil, fmt.Errorf("%s: line %d has %d columns; expected %d", label, line, len(row), dim)
	}
	values := make([]float64, dim)
	sumsq := 0.0
	for i, raw := range row {
		v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("%s: invalid number on line %d column %d", label, line, i+1)
		}
		values[i] = v
		sumsq += v * v
	}
	if math.Abs(math.Sqrt(sumsq)-1) > 1e-6 {
		return nil, fmt.Errorf("%s: line %d is not L2-normalized: norm %.8g", label, line, math.Sqrt(sumsq))
	}
	return values, nil
}

func loadSelectedQuery(path string, selected int) ([]float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	line := 0
	for {
		raw, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if line == selected {
			return parseVector(raw, path, line+1)
		}
		line++
	}
	return nil, fmt.Errorf("query index %d not found in %s (only %d rows)", selected, path, line)
}

func readChunk(r *csv.Reader, path string, initialRow, capacity int) ([][]float64, error) {
	chunk := make([][]float64, 0, capacity)
	for len(chunk) < capacity {
		raw, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, initialRow+len(chunk)+1, err)
		}
		values, err := parseVector(raw, path, initialRow+len(chunk)+1)
		if err != nil {
			return nil, err
		}
		chunk = append(chunk, values)
	}
	return chunk, nil
}

func main() {
	source := flag.String("pipeline-dir", filepath.Join(os.Getenv("HOME"), "CyperCare/preprocessing/data/processed/diabetes"), "preprocessed Diabetes 64D directory; uses CSV files directly")
	queryIndex := flag.Int("query-index", 0, "zero-based index in query_vectors.csv (0..19)")
	topk := flag.Int("topk", 5, "number of ranked records")
	maxRecords := flag.Int("max-records", 0, "process only first N DB records (0=all; useful for a two-group smoke test)")
	output := flag.String("output", "data/diabetes/results/full_query_00.json", "JSON report path")
	flag.Parse()
	if *queryIndex < 0 || *maxRecords < 0 || *topk < 1 {
		panic("query-index and max-records must be nonnegative, topk positive")
	}
	ids, err := readDiabetesIDs(filepath.Join(*source, "database_ids.csv"))
	check(err)
	if *maxRecords > len(ids) {
		panic("-max-records is larger than registered database")
	}
	target := len(ids)
	if *maxRecords > 0 {
		target = *maxRecords
	}
	if *topk > target {
		panic("-topk exceeds record count")
	}
	q, err := loadSelectedQuery(filepath.Join(*source, "query_vectors.csv"), *queryIndex)
	check(err)
	filepathDB := filepath.Join(*source, "database_vectors.csv")
	f, err := os.Open(filepathDB)
	check(err)
	defer f.Close()
	dbReader := csv.NewReader(f)
	dbReader.ReuseRecord = true
	const groupSize = batchSize * subDim // 8192 database records -> at most 32 ciphertext blocks
	expectedGroups := (target + groupSize - 1) / groupSize
	fmt.Printf("Diabetes FULL CKKS HE-Cossim: %d records x %dD, query %d, %d groups (at most %d records/group)\n", target, dim, *queryIndex, expectedGroups, groupSize)

	clock := time.Now()
	params, err := hefloat.NewParametersFromLiteral(hefloat.ParametersLiteral{
		LogN: logN, LogQ: []int{33, 30, 30, 30}, LogP: []int{35},
		LogDefaultScale: 30, RingType: ring.ConjugateInvariant,
	})
	check(err)
	keygen := rlwe.NewKeyGenerator(params)
	sk := keygen.GenSecretKeyNew()
	pk := keygen.GenPublicKeyNew(sk)
	rlk := keygen.GenRelinearizationKeyNew(sk)
	gks := keygen.GenGaloisKeysNew(makeGaloisElements(params, subDim), sk)
	evk := rlwe.NewMemEvaluationKeySet(rlk, gks...)
	encoder := hefloat.NewEncoder(params)
	encryptor := hefloat.NewEncryptor(params, pk)
	decryptor := hefloat.NewDecryptor(params, sk)
	eval := hefloat.NewEvaluator(params, evk)
	keyMs := time.Since(clock).Milliseconds()

	clock = time.Now()
	querySlots := make([]float64, slots)
	for i := 0; i < slots/dim; i++ {
		copy(querySlots[i*dim:(i+1)*dim], q)
	}
	queryCt := encryptSlots(encoder, encryptor, params, querySlots)
	queryMs := time.Since(clock).Milliseconds()

	refScores := make([]float64, 0, target)
	heScores := make([]float64, 0, target)
	var dbMs, heMs, decMs int64
	totalBlocks := 0
	sumError, maxError := 0.0, 0.0
	recordsProcessed := 0
	for group := 0; recordsProcessed < target; group++ {
		count := target - recordsProcessed
		if count > groupSize {
			count = groupSize
		}
		chunk, err := readChunk(dbReader, filepathDB, recordsProcessed, count)
		check(err)
		if len(chunk) != count {
			panic(fmt.Sprintf("DB ended prematurely: wanted %d rows; read %d", target, recordsProcessed+len(chunk)))
		}
		blocks := (len(chunk) + batchSize - 1) / batchSize
		totalBlocks += blocks
		clock = time.Now()
		encrypted := make([][]*rlwe.Ciphertext, blocks)
		for b := 0; b < blocks; b++ {
			encrypted[b] = make([]*rlwe.Ciphertext, parts)
			start := b * batchSize
			end := start + batchSize
			if end > len(chunk) {
				end = len(chunk)
			}
			for half := 0; half < parts; half++ {
				packed := make([]float64, slots)
				for local, row := range chunk[start:end] {
					copy(packed[local*subDim:(local+1)*subDim], row[half*subDim:(half+1)*subDim])
				}
				encrypted[b][half] = encryptSlots(encoder, encryptor, params, packed)
			}
		}
		dbMs += time.Since(clock).Milliseconds()
		clock = time.Now()
		resultCt := heCossim64(queryCt, encrypted, eval)
		heMs += time.Since(clock).Milliseconds()
		clock = time.Now()
		decrypted := make([]float64, slots)
		check(encoder.Decode(decryptor.DecryptNew(resultCt), decrypted))
		decMs += time.Since(clock).Milliseconds()
		for local, row := range chunk {
			plain := cosine(q, row)
			compressedSlot := (local%batchSize)*subDim + (local / batchSize)
			estimate := decrypted[compressedSlot]
			errAbs := math.Abs(estimate - plain)
			if errAbs > maxError {
				maxError = errAbs
			}
			sumError += errAbs
			refScores = append(refScores, plain)
			heScores = append(heScores, estimate)
		}
		recordsProcessed += len(chunk)
		fmt.Printf("group %02d/%02d: %d records processed (total %d/%d), %d encrypted DB halves\n", group+1, expectedGroups, len(chunk), recordsProcessed, target, blocks*parts)
		// Explicitly release ciphertext blocks before loading the next group.
		encrypted, chunk, resultCt = nil, nil, nil
		if group%3 == 2 {
			runtime.GC()
		}
	}
	if *maxRecords == 0 {
		// Confirm that the database CSV has no extra row that would silently be ignored.
		if _, err := dbReader.Read(); !errors.Is(err, io.EOF) {
			if err == nil {
				panic("database_vectors.csv has more rows than database_ids.csv")
			}
			panic(err)
		}
	}
	refOrder := ordered(refScores)
	heOrder := ordered(heScores)
	report := Report{
		Algorithm:         "CyperCare Diabetes 64D multi-group CKKS HE-Cossim (local single-process prototype)",
		QueryIndex:        *queryIndex,
		Groups:            expectedGroups,
		DatabaseEncrypted: true, QueryEncrypted: true, DatabaseRecords: target,
		BatchCiphertexts: totalBlocks * parts,
		MaxError:         maxError, MeanError: sumError / float64(target), TopKExact: true,
		Milliseconds: map[string]int64{
			"key_generation": keyMs, "query_encryption": queryMs,
			"database_encryption": dbMs, "he_matching": heMs, "decryption": decMs,
		},
	}
	for rank := 0; rank < *topk; rank++ {
		idx := heOrder[rank]
		report.CKKSTopK = append(report.CKKSTopK, Hit{
			Rank: rank + 1, RecordID: ids[idx], PlainScore: refScores[idx],
			HEApproxScore: heScores[idx], Error: math.Abs(refScores[idx] - heScores[idx]),
		})
		report.PlainTopK = append(report.PlainTopK, ids[refOrder[rank]])
		if idx != refOrder[rank] {
			report.TopKExact = false
		}
	}
	fmt.Printf("max abs error: %.8g   mean abs error: %.8g\n", report.MaxError, report.MeanError)
	fmt.Printf("Top-%d exact order: %t\n", *topk, report.TopKExact)
	fmt.Printf("timings (ms): key=%d query=%d DB=%d HE-match=%d decrypt=%d\n", keyMs, queryMs, dbMs, heMs, decMs)
	fmt.Println("rank  record       plain-cosine    ckks-cosine    |error|")
	for _, hit := range report.CKKSTopK {
		fmt.Printf("%4d  %-12s %.8f      %.8f      %.2g\n", hit.Rank, hit.RecordID, hit.PlainScore, hit.HEApproxScore, hit.Error)
	}
	if *output != "" {
		check(os.MkdirAll(filepath.Dir(*output), 0750))
		b, err := json.MarshalIndent(report, "", "  ")
		check(err)
		check(os.WriteFile(*output, b, 0600))
		fmt.Println("Report:", *output)
	}
}
