package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type countingResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *countingResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func simulatedDelay(rawQuery string, minMs, spanMs int) time.Duration {
	ms := minMs + (len(rawQuery)*37)%spanMs
	return time.Duration(ms) * time.Millisecond
}

func decodeLoop(s string) string {
	cur := s
	for i := 0; i < 4; i++ {
		next, err := url.QueryUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return strings.ToLower(cur)
}

func hasSQLSyntaxError(rawQuery string) bool {
	dec := decodeLoop(rawQuery)
	if strings.Contains(dec, "errprobe") {
		return true
	}

	singleQuotes := strings.Count(dec, "'")
	if singleQuotes%2 == 1 && !strings.Contains(dec, "--") && !strings.Contains(dec, "#") {
		return true
	}
	if strings.Contains(dec, "extractvalue(") || strings.Contains(dec, "updatexml(") {
		return true
	}
	return false
}

func isLowDelayProbe(rawQuery string) bool {
	return strings.Contains(decodeLoop(rawQuery), "low_delay_probe")
}

func isTimeBlindProbe(rawQuery string) bool {
	dec := decodeLoop(rawQuery)
	markers := []string{
		"sleep(",
		"benchmark(",
		"waitfor delay",
		"pg_sleep(",
		"randomblob(",
		"heavy_like_probe",
		"blind_timing_probe",
	}
	for _, m := range markers {
		if strings.Contains(dec, m) {
			return true
		}
	}
	return false
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "alamat listen loopback")
	logPath := flag.String("log", filepath.Join("data", "access_extended.log"), "lokasi file output extended access log")
	flag.Parse()

	if !isLoopbackAddr(*addr) {
		log.Fatalf("menolak bind alamat non-loopback %q (Security Guidelines mewajibkan testbed lokal terisolasi)", *addr)
	}

	if err := os.MkdirAll(filepath.Dir(*logPath), 0755); err != nil {
		log.Fatalf("gagal membuat direktori log: %v", err)
	}

	logFile, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		log.Fatalf("gagal membuka file log: %v", err)
	}
	defer logFile.Close()

	var logMu sync.Mutex

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/products/search", func(w http.ResponseWriter, r *http.Request) {
		rawQ := r.URL.RawQuery
		if isLowDelayProbe(rawQ) {
			time.Sleep(1100 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[],"status":"ok"}`))
			return
		}
		if isTimeBlindProbe(rawQ) {
			time.Sleep(simulatedDelay(rawQ, 1650, 400))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[],"status":"ok"}`))
			return
		}
		if hasSQLSyntaxError(rawQ) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"SQL syntax error near query input"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"results":[{"id":1,"name":"Sample Item"}],"status":"ok"}`))
	})

	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		rawQ := r.URL.RawQuery
		if isLowDelayProbe(rawQ) {
			time.Sleep(1100 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"item":{"id":1,"name":"Widget"}}`))
			return
		}
		if isTimeBlindProbe(rawQ) {
			time.Sleep(simulatedDelay(rawQ, 1650, 400))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"item":{"id":1,"name":"Widget"}}`))
			return
		}
		if hasSQLSyntaxError(rawQ) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"unclosed quotation mark in SQL expression"}`))
			return
		}
		idParam := r.URL.Query().Get("id")
		if strings.HasPrefix(idParam, "missing-") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"item not found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"item":{"id":1,"name":"Widget"}}`))
	})

	mux.HandleFunc("/catalog", func(w http.ResponseWriter, r *http.Request) {
		cat := r.URL.Query().Get("category")
		sortBy := r.URL.Query().Get("sort")
		if cat == "reports" && sortBy == "annual" {

			time.Sleep(1700 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"catalog":"ok"}`))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found\n"))
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			mux.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		cw := &countingResponseWriter{ResponseWriter: w}
		mux.ServeHTTP(cw, r)
		rt := time.Since(start).Seconds()

		clientIP := r.Header.Get("X-Sim-Client-IP")
		if clientIP == "" {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				clientIP = r.RemoteAddr
			} else {
				clientIP = host
			}
		}

		ua := r.UserAgent()
		if ua == "" {
			ua = "-"
		}
		ref := r.Referer()
		if ref == "" {
			ref = "-"
		}

		ts := time.Now().Format("02/Jan/2006:15:04:05 -0700")
		line := fmt.Sprintf(
			"%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\" rt=%.4f\n",
			clientIP,
			ts,
			r.Method,
			r.URL.RequestURI(),
			r.Proto,
			cw.status,
			cw.bytes,
			strings.ReplaceAll(ref, `"`, `'`),
			strings.ReplaceAll(ua, `"`, `'`),
			rt,
		)

		logMu.Lock()
		_, _ = logFile.WriteString(line)
		logMu.Unlock()
	})

	log.Printf("Testbed terisolasi aktif di http://%s (log: %s)", *addr, *logPath)
	if err := http.ListenAndServe(*addr, handler); err != nil {
		log.Fatalf("server gagal berjalan: %v", err)
	}
}
