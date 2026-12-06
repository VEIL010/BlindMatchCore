package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRow(t *testing.T) {
	data := make([]string, dimension)
	data[0] = "1"
	for i := 1; i < dimension; i++ {
		data[i] = "0"
	}
	v, err := readRow(data, 1)
	if err != nil || len(v) != dimension || v[0] != 1 {
		t.Fatalf("expected normalized row: %v", err)
	}
	data[1] = "NaN"
	if _, err := readRow(data, 1); err == nil {
		t.Fatal("expected non-finite error")
	}
	data[1] = "1"
	if _, err := readRow(data, 1); err == nil {
		t.Fatal("expected bad L2 norm error")
	}
	data = data[:dimension-1]
	if _, err := readRow(data, 1); err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatal("expected dimension error")
	}
}
func TestPushTopAndTie(t *testing.T) {
	var items []scored
	for _, x := range []scored{{index: 3, Score: 0.7}, {index: 1, Score: 0.7}, {index: 2, Score: 0.8}, {index: 0, Score: -0.5}} {
		items = pushTop(items, x, 3)
	}
	if len(items) != 3 || items[0].index != 2 || items[1].index != 1 || items[2].index != 3 {
		t.Fatalf("unexpected top: %+v", items)
	}
}
func TestDot(t *testing.T) {
	if math.Abs(dot([]float64{0.6, 0.8}, []float64{0.8, 0.6})-0.96) > 1e-10 {
		t.Fatal("wrong dot")
	}
}

func TestLoadQueryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.csv")
	row := make([]string, dimension)
	row[0] = "1"
	for i := 1; i < dimension; i++ {
		row[i] = "0"
	}
	content := strings.Join(row, ",") + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	query, err := loadQuery(dir, path, 0)
	if err != nil || len(query) != dimension || query[0] != 1 {
		t.Fatalf("valid query rejected: %v", err)
	}
	if _, err := loadQuery(dir, path, 1); err == nil {
		t.Fatal("expected conflicting index error")
	}
	if err := os.WriteFile(path, []byte(content+content), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadQuery(dir, path, 0); err == nil {
		t.Fatal("expected multirow rejection")
	}
	if err := os.WriteFile(path, []byte("1,2,3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadQuery(dir, path, 0); err == nil {
		t.Fatal("expected dimension mismatch")
	}
}
