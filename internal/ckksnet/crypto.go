// Package ckksnet implements the reusable HE-Cossim algorithm and the wire
// format for the CyperCare localhost client/server research prototype.
// It intentionally NEVER stores a secret key on the server.
package ckksnet

import (
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/tuneinsight/lattigo/v5/core/rlwe"
	"github.com/tuneinsight/lattigo/v5/he/hefloat"
	"github.com/tuneinsight/lattigo/v5/ring"
)

const (
	Slots      = 1 << 13
	MaxRecords = 8192 // MVP: one result ciphertext per session
	Parts      = 2
)

func Parameters() (hefloat.Parameters, error) {
	return hefloat.NewParametersFromLiteral(hefloat.ParametersLiteral{
		LogN: 13, LogQ: []int{33, 30, 30, 30}, LogP: []int{35},
		LogDefaultScale: 30, RingType: ring.ConjugateInvariant,
	})
}

func CheckDimension(dim int) error {
	if dim != 32 && dim != 64 {
		return fmt.Errorf("dimension must be 32 or 64, got %d", dim)
	}
	return nil
}
func SubDim(dim int) int           { return dim / Parts }
func BatchSize(dim int) int        { return Slots / SubDim(dim) }
func NumBlocks(count, dim int) int { return (count + BatchSize(dim) - 1) / BatchSize(dim) }
func ScoreSlot(i, dim int) int     { return (i%BatchSize(dim))*SubDim(dim) + (i / BatchSize(dim)) }

func GaloisElements(p hefloat.Parameters, dim, blocks int) []uint64 {
	set := map[uint64]bool{}
	out := []uint64{}
	appendStep := func(step int) {
		el := p.GaloisElement(step)
		if !set[el] {
			out = append(out, el)
			set[el] = true
		}
	}
	for step := 1; step < SubDim(dim); step *= 2 {
		appendStep(step)
	}
	appendStep(-SubDim(dim))
	appendStep(SubDim(dim))
	for b := 1; b < blocks; b++ {
		appendStep(-b)
	}
	return out
}

func ReadVectors(path string, dim int) ([][]float64, error) {
	if err := CheckDimension(dim); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	r := csv.NewReader(file)
	records, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("empty vectors: %s", path)
	}
	out := make([][]float64, len(records))
	for i, row := range records {
		if len(row) != dim {
			return nil, fmt.Errorf("%s row %d: expected %d columns; got %d", path, i+1, dim, len(row))
		}
		v := make([]float64, dim)
		sumsq := 0.0
		for j, s := range row {
			n, e := strconv.ParseFloat(strings.TrimSpace(s), 64)
			if e != nil || math.IsNaN(n) || math.IsInf(n, 0) {
				return nil, fmt.Errorf("%s row %d column %d: invalid float", path, i+1, j+1)
			}
			v[j] = n
			sumsq += n * n
		}
		if math.Abs(math.Sqrt(sumsq)-1) > 1e-6 {
			return nil, fmt.Errorf("%s row %d: not L2-normalized", path, i+1)
		}
		out[i] = v
	}
	return out, nil
}
func ReadIDs(path string) ([]string, error) {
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

func EncryptSlots(p hefloat.Parameters, encoder *hefloat.Encoder, encryptor *rlwe.Encryptor, packed []float64) (*rlwe.Ciphertext, error) {
	pt := hefloat.NewPlaintext(p, p.MaxLevel())
	if err := encoder.Encode(packed, pt); err != nil {
		return nil, err
	}
	return encryptor.EncryptNew(pt)
}
func EncryptQuery(p hefloat.Parameters, encoder *hefloat.Encoder, encryptor *rlwe.Encryptor, vector []float64) (*rlwe.Ciphertext, error) {
	if err := CheckDimension(len(vector)); err != nil {
		return nil, err
	}
	packed := make([]float64, Slots)
	for i := 0; i < Slots/len(vector); i++ {
		copy(packed[i*len(vector):(i+1)*len(vector)], vector)
	}
	return EncryptSlots(p, encoder, encryptor, packed)
}
func EncryptBlock(p hefloat.Parameters, encoder *hefloat.Encoder, encryptor *rlwe.Encryptor, rows [][]float64, dim int) ([]*rlwe.Ciphertext, error) {
	if len(rows) == 0 || len(rows) > BatchSize(dim) {
		return nil, fmt.Errorf("block size out of bounds: %d", len(rows))
	}
	result := make([]*rlwe.Ciphertext, Parts)
	for half := 0; half < Parts; half++ {
		packed := make([]float64, Slots)
		for i, row := range rows {
			if len(row) != dim {
				return nil, fmt.Errorf("row %d dimension mismatch", i)
			}
			copy(packed[i*SubDim(dim):(i+1)*SubDim(dim)], row[half*SubDim(dim):(half+1)*SubDim(dim)])
		}
		ct, err := EncryptSlots(p, encoder, encryptor, packed)
		if err != nil {
			return nil, err
		}
		result[half] = ct
	}
	return result, nil
}

// HECossim is the same 2-way query expansion / rotate-add / CCM compression
// used by cmd/heart-match and cmd/diabetes-match; it accepts ciphertexts only.
func HECossim(query *rlwe.Ciphertext, db [][]*rlwe.Ciphertext, eval *hefloat.Evaluator, dim int) (*rlwe.Ciphertext, error) {
	if err := CheckDimension(dim); err != nil {
		return nil, err
	}
	if len(db) == 0 || len(db) > SubDim(dim) {
		return nil, errors.New("invalid number of packed blocks")
	}
	sub := SubDim(dim)
	expanded := make([]*rlwe.Ciphertext, Parts)
	for half := 0; half < Parts; half++ {
		mask := make([]float64, Slots)
		for row := 0; row < Slots/dim; row++ {
			for j := 0; j < sub; j++ {
				mask[row*dim+half*sub+j] = 1
			}
		}
		ct, err := eval.MulRelinNew(query, mask)
		if err != nil {
			return nil, err
		}
		if err := eval.Rescale(ct, ct); err != nil {
			return nil, err
		}
		shift := sub
		if half == 0 {
			shift = -sub
		}
		shifted, err := eval.RotateNew(ct, shift)
		if err != nil {
			return nil, err
		}
		if err := eval.Add(ct, shifted, ct); err != nil {
			return nil, err
		}
		expanded[half] = ct
	}
	keep := make([]float64, Slots)
	for i := 0; i < Slots; i += sub {
		keep[i] = 1
	}
	var total *rlwe.Ciphertext
	for block, halves := range db {
		if len(halves) != Parts {
			return nil, fmt.Errorf("block %d missing a ciphertext half", block)
		}
		var reduced *rlwe.Ciphertext
		for half := 0; half < Parts; half++ {
			ct, err := eval.MulRelinNew(expanded[half], halves[half])
			if err != nil {
				return nil, err
			}
			if err := eval.Rescale(ct, ct); err != nil {
				return nil, err
			}
			if reduced == nil {
				reduced = ct
			} else if err := eval.Add(reduced, ct, reduced); err != nil {
				return nil, err
			}
		}
		for shift := 1; shift < sub; shift *= 2 {
			rotated, err := eval.RotateNew(reduced, shift)
			if err != nil {
				return nil, err
			}
			if err := eval.Add(reduced, rotated, reduced); err != nil {
				return nil, err
			}
		}
		if err := eval.MulRelin(reduced, keep, reduced); err != nil {
			return nil, err
		}
		if block != 0 {
			rotated, err := eval.RotateNew(reduced, -block)
			if err != nil {
				return nil, err
			}
			reduced = rotated
		}
		if total == nil {
			total = reduced
		} else if err := eval.Add(total, reduced, total); err != nil {
			return nil, err
		}
	}
	return total, nil
}
