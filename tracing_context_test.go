package plainauth

import (
	"context"
	"testing"
)

// After a handler span, values the handler added on top of its context
// survive, whatever their type, while the tracer's own entries answer as
// before the span unless the handler set them again.
func TestHandlerContext(t *testing.T) {
	type key string
	// spanValue cannot be compared, as an OpenTelemetry span that is not
	// sampled cannot.
	type spanValue struct{ attrs []string }
	type oddArray [0]struct{ f func() }
	before := context.WithValue(context.Background(), key("span"), spanValue{[]string{"endpoint"}})
	h := &handlerContext{Context: context.WithValue(before, key("span"), spanValue{[]string{"handler"}}), before: before}
	final := context.WithValue(context.WithValue(context.WithValue(h, key("map"), map[string]int{"a": 1}), key("odd"), oddArray{}), key("slice"), []string{"b"})
	if got := final.Value(key("span")).(spanValue).attrs[0]; got != "handler" {
		t.Fatalf("during the handler the span entry is %v", got)
	}
	h.ended.Store(true)
	if got := final.Value(key("span")).(spanValue).attrs[0]; got != "endpoint" {
		t.Fatalf("after the handler the span entry is %v", got)
	}
	if m, _ := final.Value(key("map")).(map[string]int); m["a"] != 1 {
		t.Fatal("a map value was lost")
	}
	if _, ok := final.Value(key("odd")).(oddArray); !ok {
		t.Fatal("an array value was lost")
	}
	if s, _ := final.Value(key("slice")).([]string); len(s) != 1 {
		t.Fatal("a slice value was lost")
	}
	if got := final.Value(key("missing")); got != nil {
		t.Fatalf("a missing key read %v", got)
	}
	over := context.WithValue(h, key("span"), "set again")
	if got := over.Value(key("span")); got != "set again" {
		t.Fatalf("a value set over the tracer's entry is %v", got)
	}
}
