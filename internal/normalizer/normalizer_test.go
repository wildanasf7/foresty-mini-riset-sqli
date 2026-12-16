package normalizer

import "testing"

func TestNormalize_DoubleEncodingAndComments(t *testing.T) {
	raw := "q=1%2527%2520UNION%2F%2A%2A%2FSELECT%091%2C2--"
	res := Normalize(raw)

	want := "q=1' union select 1,2--"
	if res.Normalized != want {
		t.Errorf("Normalized = %q, want %q", res.Normalized, want)
	}
	if res.DecodeDepth != 2 {
		t.Errorf("DecodeDepth = %d, want 2", res.DecodeDepth)
	}
	if !res.HadInlineComments {
		t.Error("expected HadInlineComments = true")
	}
	if !res.HadEncoding {
		t.Error("expected HadEncoding = true")
	}
}

func TestNormalize_MySQLExecutableComment(t *testing.T) {
	raw := "id=1+/*!50000UNION*/+/*!50000ALL*/+/*!50000SELECT*/+1,2"
	res := Normalize(raw)

	want := "id=1 union all select 1,2"
	if res.Normalized != want {
		t.Errorf("Normalized = %q, want %q", res.Normalized, want)
	}
	if !res.HadInlineComments {
		t.Error("expected HadInlineComments = true")
	}
}

func TestNormalize_MalformedPercentPreserved(t *testing.T) {
	raw := "q=discount+100%25+and+50%+off"
	res := Normalize(raw)

	want := "q=discount 100% and 50%+ off"

	want = "q=discount 100% and 50% off"
	if res.Normalized != want {
		t.Errorf("Normalized = %q, want %q", res.Normalized, want)
	}
}
