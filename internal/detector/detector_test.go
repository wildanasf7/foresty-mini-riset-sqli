package detector

import (
	"testing"
	"time"

	"foresty-sqli-forensics/internal/logparser"
)

func makeEntry(line int, ip string, offsetSec int, query string, status int, rt float64) logparser.LogEntry {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.FixedZone("WIB", 7*3600))
	return logparser.LogEntry{
		LineNum:      line,
		ClientIP:     ip,
		Timestamp:    base.Add(time.Duration(offsetSec) * time.Second),
		Method:       "GET",
		Path:         "/products/search",
		RawQuery:     query,
		StatusCode:   status,
		ResponseTime: rt,
	}
}

func TestDetector_NormalizationCatchesTamperWhileBaselineMisses(t *testing.T) {
	entries := []logparser.LogEntry{
		makeEntry(1, "10.0.1.20", 0, "q=1%2527%2520uNiOn%2F%2A%2A%2FsElEcT%25201%2C2--", 200, 0.01),
	}

	baseRes := Analyze(entries, ModeBaseline, DefaultConfig())
	if baseRes[0].Detected {
		t.Fatalf("expected baseline to miss obfuscated tamper payload, got %v", baseRes[0].Reasons)
	}

	normRes := Analyze(entries, ModeNormalize, DefaultConfig())
	if !normRes[0].Detected {
		t.Fatal("expected ModeNormalize to detect double-encoded comment-split UNION SELECT")
	}
}

func TestDetector_BenignKeywordOverlapNotFlagged(t *testing.T) {
	entries := []logparser.LogEntry{
		makeEntry(1, "10.0.0.21", 0, "q=how+to+select+best+order+for+trade+union+update", 200, 0.02),
		makeEntry(2, "10.0.0.22", 1, "q=difference+between+drop+shipping+and+retail", 200, 0.02),
	}

	fullRes := Analyze(entries, ModeFull, DefaultConfig())
	for i, f := range fullRes {
		if f.Detected {
			t.Errorf("benign keyword-overlap query %d falsely flagged: %v (norm=%q)", i+1, f.Reasons, f.NormalizedQuery)
		}
	}
}

func TestDetector_SessionWindowCatchesBlindTimingAndIgnoresSingleSlowBenign(t *testing.T) {
	entries := []logparser.LogEntry{

		makeEntry(1, "10.0.0.5", 0, "category=reports&sort=annual", 200, 1.85),

		makeEntry(2, "10.0.1.41", 2, "id=1%20and%20case%20when%20substr(version(),1,1)=3", 200, 1.75),
		makeEntry(3, "10.0.1.41", 5, "id=1%20and%20case%20when%20substr(version(),1,1)=4", 200, 1.82),
		makeEntry(4, "10.0.1.41", 8, "id=1%20and%20case%20when%20substr(version(),1,1)=5", 200, 1.91),
	}

	entries[1].RawQuery = "id=1+timing+probe+a"
	entries[2].RawQuery = "id=1+timing+probe+b"
	entries[3].RawQuery = "id=1+timing+probe+c"

	normRes := Analyze(entries, ModeNormalize, DefaultConfig())
	if normRes[1].Detected || normRes[2].Detected || normRes[3].Detected {
		t.Fatal("expected ModeNormalize alone to miss pure timing probes without SQL keywords")
	}

	fullRes := Analyze(entries, ModeFull, DefaultConfig())
	if fullRes[0].Detected {
		t.Errorf("single benign slow query falsely flagged: %v", fullRes[0].Reasons)
	}
	for i := 1; i <= 3; i++ {
		if !fullRes[i].Detected {
			t.Errorf("expected ModeFull to flag time-based blind probe %d", i)
		}
	}
}
