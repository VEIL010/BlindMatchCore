package ckksnet

import "testing"

func TestScoreLayoutNoCollisions(t *testing.T) {
	for _, dim := range []int{32, 64} {
		occupied := map[int]bool{}
		for i := 0; i < MaxRecords; i++ {
			slot := ScoreSlot(i, dim)
			if slot < 0 || slot >= Slots {
				t.Fatalf("dim=%d index=%d has out-of-range slot %d", dim, i, slot)
			}
			if occupied[slot] {
				t.Fatalf("collision dim=%d index=%d slot=%d", dim, i, slot)
			}
			occupied[slot] = true
		}
	}
}
func TestPackingLimits(t *testing.T) {
	if BatchSize(32) != 512 || BatchSize(64) != 256 {
		t.Fatal("unexpected batch size")
	}
	if NumBlocks(283, 32) != 1 || NumBlocks(1004, 64) != 4 {
		t.Fatal("unexpected number of blocks")
	}
	if NumBlocks(8192, 64) != 32 {
		t.Fatal("unexpected group boundary")
	}
}
