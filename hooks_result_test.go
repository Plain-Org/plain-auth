package plainauth

import (
	"encoding/json"
	"testing"
)

// AddResultField appends a field to a JSON object result, keeping the other
// fields in order, and leaves redirects, pages, empty answers, dispatches,
// non-objects and taken names alone.
func TestAddResultField(t *testing.T) {
	c := &HookContext{Result: map[string]any{"b": 1, "a": "x"}}
	if !c.AddResultField("code", "value") || string(c.Result.(json.RawMessage)) != `{"a":"x","b":1,"code":"value"}` {
		t.Fatal("the field was not appended:", c.Result)
	}
	if c.AddResultField("code", "again") {
		t.Fatal("a taken name was replaced")
	}
	c = &HookContext{Result: &SessionResult{User: User{ID: "u"}}}
	if !c.AddResultField("extra", true) {
		t.Fatal("a session result did not gain the field")
	}
	var decoded map[string]any
	if json.Unmarshal(c.Result.(json.RawMessage), &decoded) != nil || decoded["extra"] != true || decoded["user"] == nil {
		t.Fatal("the session result is", string(c.Result.(json.RawMessage)))
	}
	empty := &HookContext{Result: map[string]any{}}
	if !empty.AddResultField("only", 1) || string(empty.Result.(json.RawMessage)) != `{"only":1}` {
		t.Fatal("an empty object became", empty.Result)
	}
	for _, result := range []any{nil, Redirect("/x"), HTMLPage("<p>"), XMLDocument("<x/>"), EmptyResponse{}, oauthAuthorizationDispatch{}, []any{1}, "text"} {
		c := &HookContext{Result: result}
		if c.AddResultField("code", "value") {
			t.Fatalf("%T gained a field", result)
		}
	}
	if (&HookContext{Result: map[string]any{}}).AddResultField("bad", make(chan int)) {
		t.Fatal("a value JSON cannot encode was added")
	}
}
