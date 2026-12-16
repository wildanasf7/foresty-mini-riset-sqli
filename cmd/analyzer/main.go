package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"foresty-sqli-forensics/internal/detector"
	"foresty-sqli-forensics/internal/logparser"
)

type TruthRow struct {
	LineNum  int
	Label    int
	Category string
	ClientIP string
	RawQuery string
}

type ModeMetrics struct {
	Mode          string  `json:"mode"`
	TotalSamples  int     `json:"total_samples"`
	AttackTotal   int     `json:"attack_total"`
	BenignTotal   int     `json:"benign_total"`
	TP            int     `json:"tp"`
	FP            int     `json:"fp"`
	TN            int     `json:"tn"`
	FN            int     `json:"fn"`
	TPR           float64 `json:"tpr_percent"`
	FPR           float64 `json:"fpr_percent"`
	Precision     float64 `json:"precision_percent"`
	Recall        float64 `json:"recall_percent"`
	F1Score       float64 `json:"f1_percent"`
	AnalyzeTimeMs float64 `json:"analyze_time_ms"`
}

type CategoryResult struct {
	Category    string  `json:"category"`
	Label       string  `json:"label"`
	Total       int     `json:"total"`
	BaselineHit int     `json:"baseline_hit"`
	NormHit     int     `json:"normalize_hit"`
	FullHit     int     `json:"full_hit"`
	BaselinePct float64 `json:"baseline_pct"`
	NormPct     float64 `json:"normalize_pct"`
	FullPct     float64 `json:"full_pct"`
}

type StressCategoryResult struct {
	Category string  `json:"category"`
	Label    string  `json:"label"`
	Total    int     `json:"total"`
	Flagged  int     `json:"flagged"`
	RatePct  float64 `json:"rate_pct"`
	Outcome  string  `json:"outcome"`
}

type SensitivityRow struct {
	LatencyMinCount int     `json:"latency_min_count"`
	MainTP          int     `json:"main_tp"`
	MainFP          int     `json:"main_fp"`
	MainTPR         float64 `json:"main_tpr_percent"`
	MainFPR         float64 `json:"main_fpr_percent"`
	CombinedTP      int     `json:"combined_tp"`
	CombinedFP      int     `json:"combined_fp"`
	CombinedTPR     float64 `json:"combined_tpr_percent"`
	CombinedFPR     float64 `json:"combined_fpr_percent"`
}

type BenchmarkSummary struct {
	LogFile              string                 `json:"log_file"`
	ParsedEntries        int                    `json:"parsed_entries"`
	SkippedLines         int                    `json:"skipped_lines"`
	Modes                []ModeMetrics          `json:"modes"`
	Categories           []CategoryResult       `json:"categories"`
	StressResults        []StressCategoryResult `json:"stress_results,omitempty"`
	SensitivitySweep     []SensitivityRow       `json:"sensitivity_sweep,omitempty"`
	ThroughputLines      int                    `json:"throughput_lines"`
	ThroughputParseMs    float64                `json:"throughput_parse_ms"`
	ThroughputAnalyzeMs  float64                `json:"throughput_analyze_ms"`
	ThroughputTotalMs    float64                `json:"throughput_total_ms"`
	ThroughputLinesPerSc float64                `json:"throughput_lines_per_sec"`
}

func loadTruthCSV(path string) (map[int]TruthRow, error) {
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
	if len(header) < 3 {
		return nil, fmt.Errorf("unexpected ground truth header: %v", header)
	}

	out := make(map[int]TruthRow)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		lineNum, err := strconv.Atoi(rec[0])
		if err != nil {
			return nil, fmt.Errorf("invalid line_num %q: %w", rec[0], err)
		}
		label, err := strconv.Atoi(rec[1])
		if err != nil {
			return nil, fmt.Errorf("invalid label %q: %w", rec[1], err)
		}
		out[lineNum] = TruthRow{
			LineNum:  lineNum,
			Label:    label,
			Category: rec[2],
			ClientIP: safeCol(rec, 3),
			RawQuery: safeCol(rec, 4),
		}
	}
	return out, nil
}

func safeCol(rec []string, idx int) string {
	if idx < len(rec) {
		return rec[idx]
	}
	return ""
}

func pct(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return (float64(num) / float64(den)) * 100.0
}

func evaluateMode(entries []logparser.LogEntry, truth map[int]TruthRow, mode detector.Mode, cfg detector.Config) (ModeMetrics, []detector.Finding) {
	start := time.Now()
	findings := detector.Analyze(entries, mode, cfg)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

	var tp, fp, tn, fn, atk, ben int
	for i, e := range entries {
		tr, ok := truth[e.LineNum]
		if !ok {
			continue
		}
		pred := findings[i].Detected
		if tr.Label == 1 {
			atk++
			if pred {
				tp++
			} else {
				fn++
			}
		} else {
			ben++
			if pred {
				fp++
			} else {
				tn++
			}
		}
	}

	tpr := pct(tp, tp+fn)
	fpr := pct(fp, fp+tn)
	prec := pct(tp, tp+fp)
	rec := tpr
	var f1 float64
	if prec+rec > 0 {
		f1 = (2 * prec * rec) / (prec + rec)
	}

	return ModeMetrics{
		Mode:          string(mode),
		TotalSamples:  atk + ben,
		AttackTotal:   atk,
		BenignTotal:   ben,
		TP:            tp,
		FP:            fp,
		TN:            tn,
		FN:            fn,
		TPR:           tpr,
		FPR:           fpr,
		Precision:     prec,
		Recall:        rec,
		F1Score:       f1,
		AnalyzeTimeMs: elapsedMs,
	}, findings
}

func measureThroughput(entries []logparser.LogEntry, targetLines int, cfg detector.Config) (float64, float64, float64, float64) {
	if len(entries) == 0 {
		return 0, 0, 0, 0
	}

	tmpDir, err := os.MkdirTemp("", "foresty-bench-*")
	if err != nil {
		log.Fatalf("temp dir failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	benchPath := filepath.Join(tmpDir, "bench_100k.log")
	f, err := os.Create(benchPath)
	if err != nil {
		log.Fatalf("create bench log failed: %v", err)
	}
	for i := 0; i < targetLines; i++ {
		src := entries[i%len(entries)]
		_, _ = f.WriteString(src.RawLine + "\n")
	}
	_ = f.Close()

	parseStart := time.Now()
	parsed, _, err := logparser.ParseFile(benchPath)
	if err != nil {
		log.Fatalf("parse bench log failed: %v", err)
	}
	parseMs := float64(time.Since(parseStart).Microseconds()) / 1000.0

	analyzeStart := time.Now()
	_ = detector.Analyze(parsed, detector.ModeFull, cfg)
	analyzeMs := float64(time.Since(analyzeStart).Microseconds()) / 1000.0

	totalMs := parseMs + analyzeMs
	lps := float64(len(parsed)) / (totalMs / 1000.0)
	return parseMs, analyzeMs, totalMs, lps
}

func runInteractive(entries []logparser.LogEntry, skipped int, mode detector.Mode, showAlerts int, cfg detector.Config) {
	start := time.Now()
	findings := detector.Analyze(entries, mode, cfg)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

	alertCount := 0
	ipSet := make(map[string]struct{})
	for i, f := range findings {
		if f.Detected {
			alertCount++
			ipSet[entries[i].ClientIP] = struct{}{}
		}
	}

	fmt.Println("Pemeriksa Log Forensik SQLi (Go)")
	fmt.Printf("Mode              : %s\n", mode)
	fmt.Printf("Baris Log Terbaca : %d (rusak/dilewati: %d)\n", len(entries), skipped)
	fmt.Printf("GET Terindikasi   : %d dari %d IP klien\n", alertCount, len(ipSet))
	fmt.Printf("Waktu Analisis    : %.2f ms\n", elapsedMs)
	fmt.Println("---------------------------------------------")

	shown := 0
	for i, f := range findings {
		if !f.Detected {
			continue
		}
		if shown >= showAlerts {
			break
		}
		e := entries[i]
		q := f.NormalizedQuery
		if q == "" {
			q = e.RawQuery
		}
		if len(q) > 72 {
			q = q[:72] + "..."
		}
		fmt.Printf("[TEMUAN] Baris=%-4d IP=%-11s Status=%d RT=%.3fs Lapis=%d Alasan=%s\n         Query: %s\n",
			e.LineNum, e.ClientIP, e.StatusCode, e.ResponseTime, f.DecodeDepth, detector.FormatReasons(f.Reasons), q)
		shown++
	}
	if alertCount > shown {
		fmt.Printf("... (%d temuan lainnya disembunyikan; ubah -show-alerts untuk melihat lebih banyak)\n", alertCount-shown)
	}
}

func combineEntriesAndTruth(mainEntries []logparser.LogEntry, mainTruth map[int]TruthRow, stressEntries []logparser.LogEntry, stressTruth map[int]TruthRow) ([]logparser.LogEntry, map[int]TruthRow) {
	combinedEntries := make([]logparser.LogEntry, 0, len(mainEntries)+len(stressEntries))
	combinedEntries = append(combinedEntries, mainEntries...)

	combinedTruth := make(map[int]TruthRow, len(mainTruth)+len(stressTruth))
	for k, v := range mainTruth {
		combinedTruth[k] = v
	}

	lineOffset := len(mainEntries) + 10000
	for _, se := range stressEntries {
		shifted := se
		shifted.LineNum += lineOffset
		combinedEntries = append(combinedEntries, shifted)
	}
	for k, v := range stressTruth {
		shiftedRow := v
		shiftedRow.LineNum += lineOffset
		combinedTruth[k+lineOffset] = shiftedRow
	}

	return combinedEntries, combinedTruth
}

func runStressAudit(stressLogPath, stressTruthPath string, cfg detector.Config) ([]StressCategoryResult, []logparser.LogEntry, map[int]TruthRow) {
	stressEntries, _, err := logparser.ParseFile(stressLogPath)
	if err != nil {
		log.Fatalf("failed to parse stress log %q: %v", stressLogPath, err)
	}
	stressTruth, err := loadTruthCSV(stressTruthPath)
	if err != nil {
		log.Fatalf("failed to load stress truth %q: %v", stressTruthPath, err)
	}

	findings := detector.Analyze(stressEntries, detector.ModeFull, cfg)
	catMap := make(map[string]*StressCategoryResult)
	for i, e := range stressEntries {
		tr, ok := stressTruth[e.LineNum]
		if !ok {
			continue
		}
		sc, exists := catMap[tr.Category]
		if !exists {
			lbl := "normal"
			outcome := "Batas FP (trafik normal lambat berulang)"
			if tr.Label == 1 {
				lbl = "serangan"
				outcome = "Batas FN (blind terdistribusi lintas IP)"
			}
			sc = &StressCategoryResult{
				Category: tr.Category,
				Label:    lbl,
				Outcome:  outcome,
			}
			catMap[tr.Category] = sc
		}
		sc.Total++
		if findings[i].Detected {
			sc.Flagged++
		}
	}

	var keys []string
	for k := range catMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var results []StressCategoryResult
	for _, k := range keys {
		sc := catMap[k]
		sc.RatePct = pct(sc.Flagged, sc.Total)
		results = append(results, *sc)
	}

	fmt.Println("\nUji Batas (Stress-Test, Mode Full, MinReqLambat=3)")
	fmt.Printf("%-32s %-9s %5s %9s %9s  %s\n", "Skenario", "Label", "Total", "Tertandai", "Rasio(%)", "Catatan")
	fmt.Println(strings.Repeat("-", 96))
	for _, sr := range results {
		fmt.Printf("%-32s %-9s %5d %9d %8.1f%%  %s\n",
			sr.Category, sr.Label, sr.Total, sr.Flagged, sr.RatePct, sr.Outcome)
	}

	return results, stressEntries, stressTruth
}

func runSensitivitySweep(mainEntries []logparser.LogEntry, mainTruth map[int]TruthRow, combinedEntries []logparser.LogEntry, combinedTruth map[int]TruthRow, baseCfg detector.Config) []SensitivityRow {
	counts := []int{1, 2, 3, 5}
	var rows []SensitivityRow

	for _, minCnt := range counts {
		cfg := baseCfg
		cfg.LatencyMinCount = minCnt
		mainMet, _ := evaluateMode(mainEntries, mainTruth, detector.ModeFull, cfg)

		row := SensitivityRow{
			LatencyMinCount: minCnt,
			MainTP:          mainMet.TP,
			MainFP:          mainMet.FP,
			MainTPR:         mainMet.TPR,
			MainFPR:         mainMet.FPR,
		}

		if len(combinedEntries) > len(mainEntries) {
			combMet, _ := evaluateMode(combinedEntries, combinedTruth, detector.ModeFull, cfg)
			row.CombinedTP = combMet.TP
			row.CombinedFP = combMet.FP
			row.CombinedTPR = combMet.TPR
			row.CombinedFPR = combMet.FPR
		} else {
			row.CombinedTP = mainMet.TP
			row.CombinedFP = mainMet.FP
			row.CombinedTPR = mainMet.TPR
			row.CombinedFPR = mainMet.FPR
		}

		rows = append(rows, row)
	}

	fmt.Println("\nUji Sensitivitas Ambang Batas (MinReqLambat, Jeda >= 1.5s, Window 60s)")
	fmt.Printf("%-12s | %4s %4s %8s %8s | %4s %4s %8s %8s\n",
		"MinReqLambat", "U_TP", "U_FP", "U_TPR(%)", "U_FPR(%)", "G_TP", "G_FP", "G_TPR(%)", "G_FPR(%)")
	fmt.Println(strings.Repeat("-", 80))
	for _, r := range rows {
		fmt.Printf("%-12d | %4d %4d %8.2f %8.2f | %4d %4d %8.2f %8.2f\n",
			r.LatencyMinCount, r.MainTP, r.MainFP, r.MainTPR, r.MainFPR,
			r.CombinedTP, r.CombinedFP, r.CombinedTPR, r.CombinedFPR)
	}
	fmt.Println("(U = dataset utama 692 baris; G = gabungan utama + stress-test 704 baris)")

	return rows
}

func runBenchmark(logPath, truthPath, stressLogPath, stressTruthPath, outDir string, entries []logparser.LogEntry, skipped int, cfg detector.Config) {
	truth, err := loadTruthCSV(truthPath)
	if err != nil {
		log.Fatalf("failed to load ground truth %q: %v", truthPath, err)
	}

	modes := []detector.Mode{detector.ModeBaseline, detector.ModeNormalize, detector.ModeFull}
	var allMetrics []ModeMetrics
	findingsByMode := make(map[detector.Mode][]detector.Finding)

	for _, m := range modes {
		met, fnds := evaluateMode(entries, truth, m, cfg)
		allMetrics = append(allMetrics, met)
		findingsByMode[m] = fnds
	}

	catMap := make(map[string]*CategoryResult)
	for i, e := range entries {
		tr, ok := truth[e.LineNum]
		if !ok {
			continue
		}
		cr, exists := catMap[tr.Category]
		if !exists {
			lbl := "normal"
			if tr.Label == 1 {
				lbl = "serangan"
			}
			cr = &CategoryResult{Category: tr.Category, Label: lbl}
			catMap[tr.Category] = cr
		}
		cr.Total++
		if findingsByMode[detector.ModeBaseline][i].Detected {
			cr.BaselineHit++
		}
		if findingsByMode[detector.ModeNormalize][i].Detected {
			cr.NormHit++
		}
		if findingsByMode[detector.ModeFull][i].Detected {
			cr.FullHit++
		}
	}

	var catNames []string
	for k := range catMap {
		catNames = append(catNames, k)
	}
	sort.Strings(catNames)

	var cats []CategoryResult
	for _, k := range catNames {
		cr := catMap[k]
		cr.BaselinePct = pct(cr.BaselineHit, cr.Total)
		cr.NormPct = pct(cr.NormHit, cr.Total)
		cr.FullPct = pct(cr.FullHit, cr.Total)
		cats = append(cats, *cr)
	}

	const targetLines = 100000
	parseMs, analyzeMs, totalMs, lps := measureThroughput(entries, targetLines, cfg)

	fmt.Println("Perbandingan 3 Mode Deteksi (Mode A vs B vs C)")
	fmt.Printf("Log: %s | Baris Terbaca: %d | Dilewati: %d\n\n", logPath, len(entries), skipped)
	fmt.Printf("%-11s %4s %4s %4s %4s %8s %8s %8s %8s\n",
		"Mode", "TP", "FP", "TN", "FN", "TPR(%)", "FPR(%)", "Prec(%)", "F1(%)")
	fmt.Println(strings.Repeat("-", 72))
	for _, m := range allMetrics {
		fmt.Printf("%-11s %4d %4d %4d %4d %8.2f %8.2f %8.2f %8.2f\n",
			m.Mode, m.TP, m.FP, m.TN, m.FN, m.TPR, m.FPR, m.Precision, m.F1Score)
	}

	fmt.Println("\nHasil per Kategori")
	fmt.Printf("%-26s %-9s %5s %12s %12s %12s\n",
		"Kategori", "Label", "Total", "Mode A", "Mode B", "Mode C")
	fmt.Println(strings.Repeat("-", 82))
	for _, c := range cats {
		fmt.Printf("%-26s %-9s %5d %4d (%5.1f%%) %4d (%5.1f%%) %4d (%5.1f%%)\n",
			c.Category, c.Label, c.Total,
			c.BaselineHit, c.BaselinePct,
			c.NormHit, c.NormPct,
			c.FullHit, c.FullPct)
	}

	fmt.Println("\nKecepatan Pemrosesan (100.000 Baris Log, Mode Full)")
	fmt.Printf("Waktu Parse    : %.2f ms\n", parseMs)
	fmt.Printf("Waktu Analisis : %.2f ms\n", analyzeMs)
	fmt.Printf("Total Waktu    : %.2f ms\n", totalMs)
	fmt.Printf("Kecepatan      : %.0f baris/detik\n", lps)

	fmt.Println("\nContoh Kasus Gagal (FN) & Salah Deteksi (FP) pada Mode C")
	fnShown, fpShown := 0, 0
	for i, e := range entries {
		tr, ok := truth[e.LineNum]
		if !ok {
			continue
		}
		pred := findingsByMode[detector.ModeFull][i].Detected
		if tr.Label == 1 && !pred && fnShown < 10 {
			fmt.Printf("[FN] Baris=%d Kategori=%s IP=%s Status=%d RT=%.3fs Query=%s\n",
				e.LineNum, tr.Category, e.ClientIP, e.StatusCode, e.ResponseTime, e.RawQuery)
			fnShown++
		}
		if tr.Label == 0 && pred && fpShown < 10 {
			fmt.Printf("[FP] Baris=%d Kategori=%s IP=%s Status=%d RT=%.3fs Alasan=%s Query=%s\n",
				e.LineNum, tr.Category, e.ClientIP, e.StatusCode, e.ResponseTime,
				detector.FormatReasons(findingsByMode[detector.ModeFull][i].Reasons), e.RawQuery)
			fpShown++
		}
	}
	if fnShown == 0 && fpShown == 0 {
		fmt.Println("Tidak ada FN maupun FP pada sampel utama ini.")
	}

	var stressResults []StressCategoryResult
	combinedEntries := entries
	combinedTruth := truth
	if stressLogPath != "" && stressTruthPath != "" {
		var stressEntries []logparser.LogEntry
		var stressTruth map[int]TruthRow
		stressResults, stressEntries, stressTruth = runStressAudit(stressLogPath, stressTruthPath, cfg)
		combinedEntries, combinedTruth = combineEntriesAndTruth(entries, truth, stressEntries, stressTruth)
	}

	sensitivityRows := runSensitivitySweep(entries, truth, combinedEntries, combinedTruth, cfg)

	if err := os.MkdirAll(outDir, 0755); err != nil {
		log.Fatalf("mkdir %q failed: %v", outDir, err)
	}

	summary := BenchmarkSummary{
		LogFile:              logPath,
		ParsedEntries:        len(entries),
		SkippedLines:         skipped,
		Modes:                allMetrics,
		Categories:           cats,
		StressResults:        stressResults,
		SensitivitySweep:     sensitivityRows,
		ThroughputLines:      targetLines,
		ThroughputParseMs:    parseMs,
		ThroughputAnalyzeMs:  analyzeMs,
		ThroughputTotalMs:    totalMs,
		ThroughputLinesPerSc: lps,
	}
	jsonBytes, _ := json.MarshalIndent(summary, "", "  ")
	jsonPath := filepath.Join(outDir, "benchmark_summary.json")
	if err := os.WriteFile(jsonPath, jsonBytes, 0644); err != nil {
		log.Fatalf("write json failed: %v", err)
	}

	csvPath := filepath.Join(outDir, "category_breakdown.csv")
	cf, err := os.Create(csvPath)
	if err != nil {
		log.Fatalf("create csv failed: %v", err)
	}
	cw := csv.NewWriter(cf)
	_ = cw.Write([]string{"category", "label", "total", "baseline_hit", "baseline_pct", "normalize_hit", "normalize_pct", "full_hit", "full_pct"})
	for _, c := range cats {
		_ = cw.Write([]string{
			c.Category,
			c.Label,
			strconv.Itoa(c.Total),
			strconv.Itoa(c.BaselineHit),
			fmt.Sprintf("%.2f", c.BaselinePct),
			strconv.Itoa(c.NormHit),
			fmt.Sprintf("%.2f", c.NormPct),
			strconv.Itoa(c.FullHit),
			fmt.Sprintf("%.2f", c.FullPct),
		})
	}
	cw.Flush()
	_ = cf.Close()

	sensPath := filepath.Join(outDir, "sensitivity_sweep.csv")
	sf, err := os.Create(sensPath)
	if err != nil {
		log.Fatalf("create sensitivity csv failed: %v", err)
	}
	sw := csv.NewWriter(sf)
	_ = sw.Write([]string{"latency_min_count", "main_tp", "main_fp", "main_tpr_pct", "main_fpr_pct", "combined_tp", "combined_fp", "combined_tpr_pct", "combined_fpr_pct"})
	for _, r := range sensitivityRows {
		_ = sw.Write([]string{
			strconv.Itoa(r.LatencyMinCount),
			strconv.Itoa(r.MainTP),
			strconv.Itoa(r.MainFP),
			fmt.Sprintf("%.2f", r.MainTPR),
			fmt.Sprintf("%.2f", r.MainFPR),
			strconv.Itoa(r.CombinedTP),
			strconv.Itoa(r.CombinedFP),
			fmt.Sprintf("%.2f", r.CombinedTPR),
			fmt.Sprintf("%.2f", r.CombinedFPR),
		})
	}
	sw.Flush()
	_ = sf.Close()

	fmt.Printf("\nHasil benchmark tersimpan ke %s, %s, dan %s\n", jsonPath, csvPath, sensPath)
}

func main() {
	logPath := flag.String("log", filepath.Join("data", "access_extended.log"), "lokasi file extended access log")
	modeFlag := flag.String("mode", "full", "mode deteksi: baseline | normalize | full")
	truthPath := flag.String("truth", "", "lokasi file ground_truth.csv untuk evaluasi")
	stressLogPath := flag.String("stress-log", "", "lokasi file log stress-test (opsional)")
	stressTruthPath := flag.String("stress-truth", "", "lokasi file ground truth stress-test (opsional)")
	benchmark := flag.Bool("benchmark", false, "jalankan benchmark ablation study 3 mode (wajib -truth)")
	outDir := flag.String("out-dir", "results", "direktori output hasil benchmark")
	showAlerts := flag.Int("show-alerts", 5, "jumlah contoh temuan yang ditampilkan pada mode CLI")
	flag.Parse()

	entries, skipped, err := logparser.ParseFile(*logPath)
	if err != nil {
		log.Fatalf("gagal membaca file log %q: %v", *logPath, err)
	}

	cfg := detector.DefaultConfig()
	if *benchmark {
		if *truthPath == "" {
			log.Fatal("opsi -benchmark wajib menyertakan -truth <ground_truth.csv>")
		}
		runBenchmark(*logPath, *truthPath, *stressLogPath, *stressTruthPath, *outDir, entries, skipped, cfg)
		return
	}

	mode := detector.Mode(strings.ToLower(*modeFlag))
	switch mode {
	case detector.ModeBaseline, detector.ModeNormalize, detector.ModeFull:
	default:
		log.Fatalf("mode tidak valid %q (pilih baseline, normalize, atau full)", *modeFlag)
	}

	runInteractive(entries, skipped, mode, *showAlerts, cfg)
}
