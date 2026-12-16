package detector

import (
	"regexp"
	"sort"
	"strings"

	"foresty-sqli-forensics/internal/logparser"
	"foresty-sqli-forensics/internal/normalizer"
)

type Mode string

const (
	ModeBaseline  Mode = "baseline"
	ModeNormalize Mode = "normalize"
	ModeFull      Mode = "full"
)

type Config struct {
	WindowSeconds       float64
	LatencyThreshold    float64
	LatencyMinCount     int
	MinWindowReqs       int
	MinErrorCount       int
	ErrorRatioThreshold float64
}

func DefaultConfig() Config {
	return Config{
		WindowSeconds:       60.0,
		LatencyThreshold:    1.5,
		LatencyMinCount:     3,
		MinWindowReqs:       5,
		MinErrorCount:       4,
		ErrorRatioThreshold: 0.25,
	}
}

type Finding struct {
	LineNum         int
	ClientIP        string
	Mode            Mode
	Detected        bool
	Reasons         []string
	NormalizedQuery string
	DecodeDepth     int
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

var baselinePatterns = []namedPattern{
	{name: "baseline:union_select", re: regexp.MustCompile(`(?i)\bunion\b.*\bselect\b`)},
	{name: "baseline:tautology_quote", re: regexp.MustCompile(`(?i)'\s*or\s*'?1'?\s*=\s*'?1`)},
	{name: "baseline:tautology_num", re: regexp.MustCompile(`(?i)\bor\b\s+\d+\s*=\s*\d+`)},
	{name: "baseline:select_from", re: regexp.MustCompile(`(?i)\bselect\b.+\bfrom\b`)},
	{name: "baseline:drop_table", re: regexp.MustCompile(`(?i)\bdrop\s+table\b`)},
	{name: "baseline:sleep_func", re: regexp.MustCompile(`(?i)\bsleep\s*\(\s*\d+\s*\)`)},
	{name: "baseline:waitfor_delay", re: regexp.MustCompile(`(?i)\bwaitfor\s+delay\b`)},
	{name: "baseline:quote_comment", re: regexp.MustCompile(`(?i)'\s*--`)},
}

var normalizedPatterns = []namedPattern{
	{name: "norm:union_select", re: regexp.MustCompile(`\bunion\s+(?:all\s+)?select\b`)},
	{name: "norm:tautology", re: regexp.MustCompile(`(?:'|"|\)|\b)\s*(?:or|and)\s+(?:'?\d+'?\s*(?:=|!=|<>|<|>)\s*'?\d+'?|'[^']+'\s*=\s*'[^'&]+|true\b)`)},
	{name: "norm:between_tautology", re: regexp.MustCompile(`(?:'|"|\d)\s+(?:and|or)\s+\d+\s+between\s+\d+\s+and\s+\d+`)},
	{name: "norm:sql_dml_ddl", re: regexp.MustCompile(`(?:;|'|"|\))\s*(?:select\b.*\bfrom\b|drop\s+table\b|delete\s+from\b|update\s+\w+\s+set\b|insert\s+into\b)|\b(?:information_schema|sqlite_master)\b`)},
	{name: "norm:sql_func", re: regexp.MustCompile(`\b(?:extractvalue|updatexml|load_file|group_concat|concat|char|hex|substr|substring|ascii|sleep|benchmark|pg_sleep|randomblob)\s*\(|\bwaitfor\s+delay\b`)},
	{name: "norm:comment_after_quote", re: regexp.MustCompile(`['"]\s*(?:--|#|;)`)},
}

var doubleEncodedTokenRe = regexp.MustCompile(`(?:['"]|--|\bunion\b|\bselect\b|\bor\s+\d|\band\s+\d|\bwaitfor\b|\bsleep\b)`)
var suspiciousErrorSyntaxRe = regexp.MustCompile(`(?:['"\\]|--|\bunion\b|\bselect\b|\bfrom\b|\bwhere\b|\border\s+by\b|\)\s*$)`)

func Analyze(entries []logparser.LogEntry, mode Mode, cfg Config) []Finding {
	findings := make([]Finding, len(entries))

	for i, entry := range entries {
		f := Finding{
			LineNum:  entry.LineNum,
			ClientIP: entry.ClientIP,
			Mode:     mode,
		}

		if entry.Method != "GET" || entry.RawQuery == "" {
			findings[i] = f
			continue
		}

		if mode == ModeBaseline {
			for _, pat := range baselinePatterns {
				if pat.re.MatchString(entry.RawQuery) {
					f.Detected = true
					f.Reasons = append(f.Reasons, pat.name)
				}
			}
			findings[i] = f
			continue
		}

		norm := normalizer.Normalize(entry.RawQuery)
		f.NormalizedQuery = norm.Normalized
		f.DecodeDepth = norm.DecodeDepth

		for _, pat := range normalizedPatterns {
			if pat.re.MatchString(norm.Normalized) {
				f.Detected = true
				f.Reasons = append(f.Reasons, pat.name)
			}
		}

		if norm.DecodeDepth >= 2 && doubleEncodedTokenRe.MatchString(norm.Normalized) {
			f.Detected = true
			f.Reasons = append(f.Reasons, "norm:double_encoded_sqli")
		}

		findings[i] = f
	}

	if mode != ModeFull {
		return findings
	}

	ipIndices := make(map[string][]int)
	for i, entry := range entries {
		if entry.Method != "GET" {
			continue
		}
		ipIndices[entry.ClientIP] = append(ipIndices[entry.ClientIP], i)
	}

	for _, idxs := range ipIndices {

		sort.SliceStable(idxs, func(a, b int) bool {
			return entries[idxs[a]].Timestamp.Before(entries[idxs[b]].Timestamp)
		})

		left := 0
		slowCount := 0
		errCount := 0
		suspiciousCount := 0
		lastSlowMarked := -1
		lastErrMarked := -1

		isSuspicious := func(idx int) bool {
			e := entries[idx]
			return findings[idx].Detected ||
				e.StatusCode >= 500 ||
				suspiciousErrorSyntaxRe.MatchString(findings[idx].NormalizedQuery)
		}

		for right := 0; right < len(idxs); right++ {
			rIdx := idxs[right]
			rightEntry := entries[rIdx]
			if rightEntry.ResponseTime >= cfg.LatencyThreshold {
				slowCount++
			}
			if rightEntry.StatusCode >= 400 {
				errCount++
			}
			if isSuspicious(rIdx) {
				suspiciousCount++
			}

			for left < right && rightEntry.Timestamp.Sub(entries[idxs[left]].Timestamp).Seconds() > cfg.WindowSeconds {
				lIdx := idxs[left]
				leftEntry := entries[lIdx]
				if leftEntry.ResponseTime >= cfg.LatencyThreshold {
					slowCount--
				}
				if leftEntry.StatusCode >= 400 {
					errCount--
				}
				if isSuspicious(lIdx) {
					suspiciousCount--
				}
				left++
			}

			windowLen := right - left + 1

			if slowCount >= cfg.LatencyMinCount {
				startK := left
				if lastSlowMarked+1 > startK {
					startK = lastSlowMarked + 1
				}
				for k := startK; k <= right; k++ {
					idx := idxs[k]
					if entries[idx].ResponseTime >= cfg.LatencyThreshold {
						addReason(&findings[idx], "session:time_based_blind_spike")
					}
				}
				lastSlowMarked = right
			}

			if windowLen >= cfg.MinWindowReqs && errCount >= cfg.MinErrorCount {
				errRatio := float64(errCount) / float64(windowLen)
				if errRatio >= cfg.ErrorRatioThreshold && suspiciousCount > 0 {
					startK := left
					if lastErrMarked+1 > startK {
						startK = lastErrMarked + 1
					}
					for k := startK; k <= right; k++ {
						idx := idxs[k]
						if entries[idx].StatusCode >= 400 {
							addReason(&findings[idx], "session:error_burst_sqli")
						}
					}
					lastErrMarked = right
				}
			}
		}
	}

	return findings
}

func addReason(f *Finding, reason string) {
	f.Detected = true
	for _, existing := range f.Reasons {
		if existing == reason {
			return
		}
	}
	f.Reasons = append(f.Reasons, reason)
}

func FormatReasons(reasons []string) string {
	if len(reasons) == 0 {
		return "-"
	}
	return strings.Join(reasons, ",")
}
