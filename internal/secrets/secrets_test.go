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

func TestResolve(t *testing.T) {
	env := func(k string) string { return map[string]string{"SET": " v \n"}[k] }
	if s, err := Resolve("env://SET", env); err != nil || s.Reveal() != "v" {
		t.Fatalf("got %q, %v", s.Reveal(), err)
	}
	for _, ref := range []string{"env://UNSET", "gcp-sm://x", "sk-EXAMPLE-literal"} {
		_, err := Resolve(ref, env)
		if err == nil || strings.Contains(err.Error(), "EXAMPLE") {
			t.Errorf("Resolve(%q) = %v", ref, err)
		}
	}
}
