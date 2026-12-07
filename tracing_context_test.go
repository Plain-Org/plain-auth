package plainauth

import (
	"context"
	"testing"
)

// After a handler span, values the handler added survive, including values
// that cannot be compared, while the tracer's own entry reverts to the one
// before the span unless the handler set it again.
func TestUnspannedContext(t *testing.T) {
	type key string
	parent := context.WithValue(context.Background(), key("span"), "endpoint")
	span := context.WithValue(parent, key("span"), "handler")
	final := context.WithValue(context.WithValue(span, key("map"), map[string]int{"a": 1}), key("slice"), []string{"b"})
	u := unspanned{final, span, parent}
	if got := u.Value(key("span")); got != "endpoint" {
		t.Fatalf("the tracer's entry is %v", got)
	}
	if m, _ := u.Value(key("map")).(map[string]int); m["a"] != 1 {
		t.Fatal("a map value was lost")
	}
	if s, _ := u.Value(key("slice")).([]string); len(s) != 1 {
		t.Fatal("a slice value was lost")
	}
	if got := u.Value(key("missing")); got != nil {
		t.Fatalf("a missing key read %v", got)
	}
	over := unspanned{context.WithValue(span, key("span"), "set again"), span, parent}
	if got := over.Value(key("span")); got != "set again" {
		t.Fatalf("a value set over the tracer's entry is %v", got)
	}
	// A map the tracer itself stored cannot be compared, so it stays.
	mapped := context.WithValue(parent, key("span"), map[string]int{})
	if _, ok := (unspanned{mapped, mapped, parent}).Value(key("span")).(map[string]int); !ok {
		t.Fatal("an incomparable tracer entry was not kept")
	}
}
