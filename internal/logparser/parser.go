package logparser

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const nginxTimeLayout = "02/Jan/2006:15:04:05 -0700"

type LogEntry struct {
	LineNum      int
	ClientIP     string
	Timestamp    time.Time
	Method       string
	RawURI       string
	Path         string
	RawQuery     string
	StatusCode   int
	BodyBytes    int64
	Referer      string
	UserAgent    string
	ResponseTime float64
	RawLine      string
}

var linePattern = regexp.MustCompile(
	`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"\s+rt=([0-9]+(?:\.[0-9]+)?)\s*$`,
)

func ParseLine(lineNum int, line string) (LogEntry, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return LogEntry{}, errors.New("empty log line")
	}

	m := linePattern.FindStringSubmatch(trimmed)
	if m == nil {
		return LogEntry{}, fmt.Errorf("line %d: does not match extended log format", lineNum)
	}

	ts, err := time.Parse(nginxTimeLayout, m[2])
	if err != nil {
		return LogEntry{}, fmt.Errorf("line %d: invalid timestamp %q: %w", lineNum, m[2], err)
	}

	reqParts := strings.SplitN(m[3], " ", 3)
	if len(reqParts) < 2 {
		return LogEntry{}, fmt.Errorf("line %d: malformed request field %q", lineNum, m[3])
	}
	method := strings.ToUpper(reqParts[0])
	rawURI := reqParts[1]

	path := rawURI
	rawQuery := ""
	if idx := strings.IndexByte(rawURI, '?'); idx >= 0 {
		path = rawURI[:idx]
		rawQuery = rawURI[idx+1:]
	}

	status, err := strconv.Atoi(m[4])
	if err != nil {
		return LogEntry{}, fmt.Errorf("line %d: invalid status %q: %w", lineNum, m[4], err)
	}

	var bodyBytes int64
	if m[5] != "-" {
		bodyBytes, err = strconv.ParseInt(m[5], 10, 64)
		if err != nil {
			return LogEntry{}, fmt.Errorf("line %d: invalid body bytes %q: %w", lineNum, m[5], err)
		}
	}

	rt, err := strconv.ParseFloat(m[8], 64)
	if err != nil {
		return LogEntry{}, fmt.Errorf("line %d: invalid response time %q: %w", lineNum, m[8], err)
	}

	return LogEntry{
		LineNum:      lineNum,
		ClientIP:     m[1],
		Timestamp:    ts,
		Method:       method,
		RawURI:       rawURI,
		Path:         path,
		RawQuery:     rawQuery,
		StatusCode:   status,
		BodyBytes:    bodyBytes,
		Referer:      m[6],
		UserAgent:    m[7],
		ResponseTime: rt,
		RawLine:      trimmed,
	}, nil
}

func ParseFile(path string) ([]LogEntry, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	var entries []LogEntry
	skipped := 0
	scanner := bufio.NewScanner(f)

	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		text := scanner.Text()
		if strings.TrimSpace(text) == "" {
			continue
		}
		entry, parseErr := ParseLine(lineNum, text)
		if parseErr != nil {
			skipped++
			continue
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}

	return entries, skipped, nil
}
