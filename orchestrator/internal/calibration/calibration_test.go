package calibration

import (
	"math"
	"sort"
	"strconv"
	"testing"
)

func TestVectorsMatchPython(t *testing.T) {
	// те же векторы — ml-service/tests/test_llm_triage.py::test_calibration_hash_vectors
	cases := []struct {
		fp   string
		want float64
	}{{"abc:0", 0.757957930129919}, {"x:1", 0.200166946052395}}
	for _, c := range cases {
		if got := U("https://example.org/p.git", c.fp); math.Abs(got-c.want) > 1e-12 {
			t.Fatalf("U(%s) = %.15f, want %.15f", c.fp, got, c.want)
		}
	}
	if !In("https://example.org/p.git", "x:1", 0.25) || In("https://example.org/p.git", "abc:0", 0.25) {
		t.Fatal("membership mismatch")
	}
	if In("r", "", 1) {
		t.Fatal("empty fingerprint must not be sampled")
	}
}

func TestNeeded(t *testing.T) {
	if Needed(0.05) != 19 || Needed(0.1) != 9 {
		t.Fatalf("Needed: %d %d", Needed(0.05), Needed(0.1))
	}
}

func TestMode(t *testing.T) {
	for v, want := range map[string]string{"llm:q#v1+warning-triage/2/cold": "cold", "warning-triage/2/warm": "warm",
		"x/hot": "hot", "v2.0.0": "", "warning-triage/2": ""} {
		if got := Mode(v); got != want {
			t.Fatalf("Mode(%q) = %q", v, got)
		}
	}
}

func TestPrefixTruesStopsAtFirstUndecided(t *testing.T) {
	repo := "https://example.org/p.git"
	var calib []string
	for i := 0; len(calib) < 4; i++ {
		if fp := "c" + strconv.Itoa(i); In(repo, fp, 0.25) {
			calib = append(calib, fp)
		}
	}
	sort.Slice(calib, func(i, j int) bool { return U(repo, calib[i]) < U(repo, calib[j]) })
	pop := []string{calib[3], calib[1], calib[0], calib[2], calib[0]} // порядок и повторы не важны
	// решения по 1-му, 2-му и 4-му; 3-й без решения — 4-й в префикс не входит
	dec := map[string]bool{calib[0]: true, calib[1]: false, calib[3]: true}
	if got := PrefixTrues(repo, 0.25, pop, dec); got != 1 {
		t.Fatalf("prefix trues = %d, want 1", got)
	}
	dec[calib[2]] = true
	if got := PrefixTrues(repo, 0.25, pop, dec); got != 3 {
		t.Fatalf("prefix trues = %d, want 3", got)
	}
}
