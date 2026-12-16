package normalizer

import (
	"regexp"
	"strings"
)

const maxDecodePasses = 5

type NormResult struct {
	Normalized        string
	DecodeDepth       int
	HadInlineComments bool
	HadEncoding       bool
}

var (
	mysqlExecCommentRe = regexp.MustCompile(`/\*!(?:\d+)?([\s\S]*?)\*/`)
	inlineCommentRe    = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	multiSpaceRe       = regexp.MustCompile(`\s+`)
)

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'f') ||
		(b >= 'A' && b <= 'F')
}

func fromHex(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	default:
		return 0
	}
}

func safeURLDecode(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
				val := (fromHex(s[i+1]) << 4) | fromHex(s[i+2])
				b.WriteByte(val)
				i += 2
			} else {
				b.WriteByte('%')
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func Normalize(rawQuery string) NormResult {
	current := rawQuery
	decodeDepth := 0

	for pass := 0; pass < maxDecodePasses; pass++ {
		decoded := safeURLDecode(current)
		if decoded == current {
			break
		}
		decodeDepth++
		current = decoded
	}

	hadComments := false
	if mysqlExecCommentRe.MatchString(current) {
		hadComments = true
		current = mysqlExecCommentRe.ReplaceAllString(current, " $1 ")
	}
	if inlineCommentRe.MatchString(current) {
		hadComments = true
		current = inlineCommentRe.ReplaceAllString(current, " ")
	}

	current = strings.ToLower(current)

	var cleaned strings.Builder
	cleaned.Grow(len(current))
	for i := 0; i < len(current); i++ {
		ch := current[i]
		if ch == '\t' || ch == '\r' || ch == '\n' || ch == 0 {
			cleaned.WriteByte(' ')
		} else {
			cleaned.WriteByte(ch)
		}
	}

	normalized := strings.TrimSpace(multiSpaceRe.ReplaceAllString(cleaned.String(), " "))

	return NormResult{
		Normalized:        normalized,
		DecodeDepth:       decodeDepth,
		HadInlineComments: hadComments,
		HadEncoding:       decodeDepth > 0,
	}
}
