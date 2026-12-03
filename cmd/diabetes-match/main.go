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
	"math"
	"os"
	"path/filepath"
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

func main() {
	root := flag.String("data-dir", "data/diabetes/sample-64", "directory containing database.csv, query.csv and ids.txt")
	queryFile := flag.String("query-file", "", "optional path to a one-row query CSV (defaults to -data-dir/query.csv)")
	topk := flag.Int("topk", 5, "Top-K records (e.g. 3,5,10)")
	output := flag.String("output", "", "optional JSON report path (e.g. data/ckks_results.json)")
	flag.Parse()

	db, err := readVectors(filepath.Join(*root, "database.csv"))
	check(err)
	queryPath := filepath.Join(*root, "query.csv")
	if *queryFile != "" {
		queryPath = *queryFile
	}
	qs, err := readVectors(queryPath)
	check(err)
	if len(qs) != 1 {
		panic("query.csv must contain exactly one row")
	}
	ids, err := readIDs(filepath.Join(*root, "ids.txt"))
	check(err)
	if len(db) != len(ids) {
		panic(fmt.Sprintf("database rows=%d but ids=%d", len(db), len(ids)))
	}
	if len(db) > batchSize*subDim {
		panic("this 64D prototype supports at most 8192 records; split larger databases into clusters")
	}
	if *topk < 1 || *topk > len(db) {
		panic("topk out of range")
	}
	q := qs[0]
	numBlocks := (len(db) + batchSize - 1) / batchSize
	fmt.Printf("Blind-Match / HE-Cossim · CKKS encrypted query + encrypted database\n")
	fmt.Printf("%d records × %d dimensions; %d packed record block(s), %d encrypted DB halves\n", len(db), dim, numBlocks, parts*numBlocks)

	started := time.Now()
	params, err := hefloat.NewParametersFromLiteral(hefloat.ParametersLiteral{
		LogN: logN, LogQ: []int{33, 30, 30, 30}, LogP: []int{35},
		LogDefaultScale: 30, RingType: ring.ConjugateInvariant,
	})
	check(err)
	keygen := rlwe.NewKeyGenerator(params)
	sk := keygen.GenSecretKeyNew()
	pk := keygen.GenPublicKeyNew(sk)
	rlk := keygen.GenRelinearizationKeyNew(sk)
	gks := keygen.GenGaloisKeysNew(makeGaloisElements(params, numBlocks), sk)
	evk := rlwe.NewMemEvaluationKeySet(rlk, gks...)
	encoder := hefloat.NewEncoder(params)
	encryptor := hefloat.NewEncryptor(params, pk)
	decryptor := hefloat.NewDecryptor(params, sk)
	eval := hefloat.NewEvaluator(params, evk)
	keyMs := time.Since(started).Milliseconds()

	started = time.Now()
	repeatedQuery := make([]float64, slots)
	for i := 0; i < slots/dim; i++ {
		copy(repeatedQuery[i*dim:(i+1)*dim], q)
	}
	queryCt := encryptSlots(encoder, encryptor, params, repeatedQuery)
	queryMs := time.Since(started).Milliseconds()

	started = time.Now()
	dbCt := make([][]*rlwe.Ciphertext, numBlocks)
	for block := 0; block < numBlocks; block++ {
		dbCt[block] = make([]*rlwe.Ciphertext, parts)
		start := block * batchSize
		end := start + batchSize
		if end > len(db) {
			end = len(db)
		}
		for half := 0; half < parts; half++ {
			packed := make([]float64, slots)
			for j, row := range db[start:end] {
				copy(packed[j*subDim:(j+1)*subDim], row[half*subDim:(half+1)*subDim])
			}
			dbCt[block][half] = encryptSlots(encoder, encryptor, params, packed)
		}
	}
	dbMs := time.Since(started).Milliseconds()

	started = time.Now()
	scoresCt := heCossim64(queryCt, dbCt, eval)
	evalMs := time.Since(started).Milliseconds()

	started = time.Now()
	decrypted := make([]float64, slots)
	check(encoder.Decode(decryptor.DecryptNew(scoresCt), decrypted))
	decMs := time.Since(started).Milliseconds()

	refScores := make([]float64, len(db))
	heScores := make([]float64, len(db))
	maxerr, sumerr := 0.0, 0.0
	for i, row := range db {
		refScores[i] = cosine(q, row)
		slot := (i%batchSize)*subDim + (i / batchSize)
		heScores[i] = decrypted[slot]
		delta := math.Abs(heScores[i] - refScores[i])
		sumerr += delta
		if delta > maxerr {
			maxerr = delta
		}
	}
	refOrder := ordered(refScores)
	heOrder := ordered(heScores)
	report := Report{
		Algorithm:         "CyperCare Diabetes 64D HE-Cossim/CCM with 2-way Input Ciphertext Expansion (LOG_NUM_INPUT_CTXT=1)",
		DatabaseEncrypted: true, QueryEncrypted: true, DatabaseRecords: len(db), BatchCiphertexts: numBlocks * parts,
		MaxError: maxerr, MeanError: sumerr / float64(len(db)), TopKExact: true,
		Milliseconds: map[string]int64{"key_generation": keyMs, "query_encryption": queryMs, "database_encryption": dbMs, "he_matching": evalMs, "decryption": decMs},
	}
	for i := 0; i < *topk; i++ {
		idx := heOrder[i]
		report.CKKSTopK = append(report.CKKSTopK, Hit{
			Rank: i + 1, RecordID: ids[idx], PlainScore: refScores[idx], HEApproxScore: heScores[idx], Error: math.Abs(heScores[idx] - refScores[idx]),
		})
		report.PlainTopK = append(report.PlainTopK, ids[refOrder[i]])
		if heOrder[i] != refOrder[i] {
			report.TopKExact = false
		}
	}
	fmt.Printf("max abs error: %.8g   mean abs error: %.8g\n", report.MaxError, report.MeanError)
	fmt.Printf("Top-%d exact order: %t\n", *topk, report.TopKExact)
	fmt.Printf("timings (ms): key=%d query=%d DB=%d HE-match=%d decrypt=%d\n", keyMs, queryMs, dbMs, evalMs, decMs)
	fmt.Println("rank  record       plain-cosine    ckks-cosine    |error|")
	for _, hit := range report.CKKSTopK {
		fmt.Printf("%4d  %-12s %.8f      %.8f      %.2g\n", hit.Rank, hit.RecordID, hit.PlainScore, hit.HEApproxScore, hit.Error)
	}
	if *output != "" {
		b, err := json.MarshalIndent(report, "", "  ")
		check(err)
		check(os.WriteFile(*output, b, 0600))
		fmt.Println("Report:", *output)
	}
}
