package logparser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseLine_ValidExtendedLog(t *testing.T) {
	line := `10.0.1.20 - - [14/Dec/2026:10:15:30 +0700] "GET /products/search?q=1%2527%20UNION/**/SELECT HTTP/1.1" 200 512 "-" "sqlmap/1.8" rt=0.0142`
	entry, err := ParseLine(1, line)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if entry.ClientIP != "10.0.1.20" {
		t.Errorf("ClientIP = %q, want 10.0.1.20", entry.ClientIP)
	}
	if entry.Method != "GET" {
		t.Errorf("Method = %q, want GET", entry.Method)
	}
	if entry.Path != "/products/search" {
		t.Errorf("Path = %q, want /products/search", entry.Path)
	}
	if entry.RawQuery != "q=1%2527%20UNION/**/SELECT" {
		t.Errorf("RawQuery = %q", entry.RawQuery)
	}
	if entry.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", entry.StatusCode)
	}
	if entry.ResponseTime != 0.0142 {
		t.Errorf("ResponseTime = %f, want 0.0142", entry.ResponseTime)
	}
}

func TestParseLine_Malformed(t *testing.T) {
	if _, err := ParseLine(2, `not a valid log line`); err == nil {
		t.Fatal("expected error for malformed line")
	}
}

func TestParseFile_WithSkippedLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	content := "10.0.0.1 - - [14/Dec/2026:10:00:00 +0700] \"GET /item?id=1 HTTP/1.1\" 200 120 \"-\" \"Mozilla/5.0\" rt=0.005\n" +
		"corrupted line\n" +
		"10.0.0.2 - - [14/Dec/2026:10:00:01 +0700] \"POST /login HTTP/1.1\" 200 64 \"-\" \"Mozilla/5.0\" rt=0.010\n"
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	entries, skipped, err := ParseFile(p)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1", skipped)
	}
	if len(entries) != 2 {
		t.Errorf("len(entries) = %d, want 2", len(entries))
	}
}
