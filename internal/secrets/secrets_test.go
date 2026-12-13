package secrets

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretNeverPrints(t *testing.T) {
	s := New("sk-EXAMPLE-value")
	holder := struct {
		S Secret
		s Secret
	}{s, s}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "secret", s, "holder", holder)
	j, err := json.Marshal(holder)
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %s %q %x %v %+v", s, s, s, s, s, s, &s, holder.S) + string(j) + log.String()
	if strings.Contains(out, "EXAMPLE") {
		t.Fatalf("secret leaked: %s", out)
	}
}

func TestValidateRefAndResolve(t *testing.T) {
	env := func(k string) string { return map[string]string{"SET": " v \n"}[k] }
	if err := ValidateRef("env://SET"); err != nil {
		t.Fatalf("ValidateRef valid: %v", err)
	}
	if s, err := Resolve("env://SET", env); err != nil || s.Reveal() != "v" {
		t.Fatalf("got %q, %v", s.Reveal(), err)
	}
	for _, ref := range []string{"env://UNSET"} {
		if err := ValidateRef(ref); err != nil {
			t.Errorf("ValidateRef(%q) = %v", ref, err)
		}
		if _, err := Resolve(ref, env); err == nil {
			t.Errorf("Resolve(%q) = nil, want error", ref)
		}
	}
	for _, ref := range []string{
		"",
		"gcp-sm://projects/p/secrets/s/versions/latest",
		"aws-sm://arn:aws:secretsmanager:region:account:secret:name",
		"sk-EXAMPLE-literal",
		"env://sk-EXAMPLE-literal",
		"env://",
		"BAD://SET",
		"http://example.com://sk-EXAMPLE-literal",
	} {
		errV := ValidateRef(ref)
		_, errR := Resolve(ref, env)
		for _, err := range []error{errV, errR} {
			if err == nil || strings.Contains(err.Error(), "EXAMPLE") {
				t.Errorf("ref %q: unexpected error %v", ref, err)
			}
		}
	}
}
