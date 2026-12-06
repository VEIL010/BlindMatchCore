// CKKS evaluation server: receives encrypted database halves and encrypted
// query, returns encrypted similarity scores. It has NO secret-key code/path.
// Bind to 127.0.0.1 only: this demo has no authentication or TLS.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/VEIL010/BlindMatchCore/internal/ckksnet"
	"github.com/tuneinsight/lattigo/v5/core/rlwe"
	"github.com/tuneinsight/lattigo/v5/he/hefloat"
)

const maxRequest = 256 << 20

type session struct {
	dimension, count int
	evalKeys         *rlwe.MemEvaluationKeySet
	blocks           [][]*rlwe.Ciphertext
	present          []bool
	mu               sync.Mutex
}
type server struct {
	mu       sync.RWMutex
	sessions map[string]*session
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, msg string) {
	respond(w, status, ckksnet.Ack{Status: "error", Message: msg})
}
func parse(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		fail(w, 405, "POST required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, 400, err.Error())
		return false
	}
	return true
}
func (s *server) find(id string) *session { s.mu.RLock(); defer s.mu.RUnlock(); return s.sessions[id] }

func (s *server) setup(w http.ResponseWriter, r *http.Request) {
	var req ckksnet.SetupRequest
	if !parse(w, r, &req) {
		return
	}
	if len(req.SessionID) < 32 || len(req.SessionID) > 128 {
		fail(w, 400, "invalid session ID")
		return
	}
	if err := ckksnet.CheckDimension(req.Dimension); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if req.RecordCount < 1 || req.RecordCount > ckksnet.MaxRecords {
		fail(w, 400, "record count exceeds MVP limit 8192")
		return
	}
	blocks := ckksnet.NumBlocks(req.RecordCount, req.Dimension)
	expectedGks := ckksnet.GaloisElements(mustParams(), req.Dimension, blocks)
	if len(req.GaloisKeys) != len(expectedGks) {
		fail(w, 400, "unexpected number of Galois keys")
		return
	}
	rlk := new(rlwe.RelinearizationKey)
	if err := rlk.UnmarshalBinary(req.RelinearizationKey); err != nil {
		fail(w, 400, "invalid relinearization key")
		return
	}
	gks := make([]*rlwe.GaloisKey, 0, len(req.GaloisKeys))
	for _, wire := range req.GaloisKeys {
		gk := new(rlwe.GaloisKey)
		if err := gk.UnmarshalBinary(wire); err != nil {
			fail(w, 400, "invalid Galois key")
			return
		}
		gks = append(gks, gk)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= 4 {
		fail(w, 503, "session limit reached; restart server to reset")
		return
	}
	if _, exists := s.sessions[req.SessionID]; exists {
		fail(w, 409, "session ID already exists")
		return
	}
	s.sessions[req.SessionID] = &session{dimension: req.Dimension, count: req.RecordCount, evalKeys: rlwe.NewMemEvaluationKeySet(rlk, gks...), blocks: make([][]*rlwe.Ciphertext, blocks), present: make([]bool, blocks)}
	log.Printf("setup accepted: %d records, %dD, %d blocks (secret key never received)", req.RecordCount, req.Dimension, blocks)
	respond(w, 200, ckksnet.Ack{Status: "ok"})
}
func mustParams() hefloat.Parameters {
	p, err := ckksnet.Parameters()
	if err != nil {
		panic(err)
	}
	return p
}
func (s *server) enroll(w http.ResponseWriter, r *http.Request) {
	var req ckksnet.BlockRequest
	if !parse(w, r, &req) {
		return
	}
	sess := s.find(req.SessionID)
	if sess == nil {
		fail(w, 404, "unknown session")
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if req.BlockIndex < 0 || req.BlockIndex >= len(sess.blocks) {
		fail(w, 400, "invalid block index")
		return
	}
	if sess.present[req.BlockIndex] {
		fail(w, 409, "block already uploaded")
		return
	}
	if len(req.Ciphertexts) != ckksnet.Parts {
		fail(w, 400, "expected two encrypted halves")
		return
	}
	decoded := make([]*rlwe.Ciphertext, ckksnet.Parts)
	for i, b := range req.Ciphertexts {
		ct, err := ckksnet.DecodeCiphertext(b)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		decoded[i] = ct
	}
	sess.blocks[req.BlockIndex] = decoded
	sess.present[req.BlockIndex] = true
	respond(w, 200, ckksnet.Ack{Status: "ok"})
}
func (s *server) search(w http.ResponseWriter, r *http.Request) {
	var req ckksnet.SearchRequest
	if !parse(w, r, &req) {
		return
	}
	sess := s.find(req.SessionID)
	if sess == nil {
		fail(w, 404, "unknown session")
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for i, ok := range sess.present {
		if !ok {
			fail(w, 409, fmt.Sprintf("enrollment incomplete; block %d missing", i))
			return
		}
	}
	q, err := ckksnet.DecodeCiphertext(req.Query)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	params, err := ckksnet.Parameters()
	if err != nil {
		fail(w, 500, "parameter error")
		return
	}
	evaluator := hefloat.NewEvaluator(params, sess.evalKeys)
	// The server only sees encrypted data and evaluation keys; no decryptor.
	started := time.Now()
	result, err := ckksnet.HECossim(q, sess.blocks, evaluator, sess.dimension)
	computeMS := float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		log.Printf("HE evaluation error: %v", err)
		fail(w, 500, "homomorphic evaluation failed")
		return
	}
	b, err := ckksnet.EncodeCiphertext(result)
	if err != nil {
		fail(w, 500, "serialization failed")
		return
	}
	respond(w, 200, ckksnet.SearchResponse{Ciphertext: b, RecordCount: sess.count, Dimension: sess.dimension, ElapsedMS: computeMS})
}

// release explicitly removes a completed batch so a streaming Client can
// process large databases without leaving 13+ sessions in server memory.
// This endpoint is intentionally available on the same loopback-only server.
func (s *server) release(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"session_id"`
	}
	if !parse(w, r, &req) {
		return
	}
	if len(req.SessionID) < 32 || len(req.SessionID) > 128 {
		fail(w, 400, "invalid session ID")
		return
	}
	s.mu.Lock()
	sess, ok := s.sessions[req.SessionID]
	if !ok {
		s.mu.Unlock()
		fail(w, 404, "unknown session")
		return
	}
	// Do not free the session while a search or upload uses its blocks.
	sess.mu.Lock()
	delete(s.sessions, req.SessionID)
	sess.mu.Unlock()
	s.mu.Unlock()
	respond(w, 200, ckksnet.Ack{Status: "ok"})
}

func main() {
	addr := flag.String("listen", "127.0.0.1:8300", "local-only address; avoid public exposure")
	flag.Parse()
	if *addr != "127.0.0.1:8300" && *addr != "localhost:8300" {
		log.Fatal("MVP only supports loopback :8300; no TLS/auth implemented")
	}
	s := &server{sessions: map[string]*session{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			fail(w, 405, "GET required")
			return
		}
		respond(w, 200, ckksnet.Ack{Status: "ok"})
	})
	mux.HandleFunc("/v1/setup", s.setup)
	mux.HandleFunc("/v1/enroll-block", s.enroll)
	mux.HandleFunc("/v1/search", s.search)
	mux.HandleFunc("/v1/release", s.release)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 20 * time.Minute, MaxHeaderBytes: 1 << 20}
	log.Printf("CKKS-only evaluation server listening at http://%s (no private key)", *addr)
	err := srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
