package goapi_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
)

// recordingTracer keeps every span it starts.
type recordingTracer struct {
	mu    sync.Mutex
	spans []*recordedSpan
}

type recordedSpan struct {
	name   string
	attrs  map[string]string
	parent *recordedSpan
	ended  int
	err    error
}

type spanKey struct{}

func (t *recordingTracer) Start(ctx context.Context, name string, attrs ...slog.Attr) (context.Context, auth.Span) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := &recordedSpan{name: name, attrs: map[string]string{}}
	for _, a := range attrs {
		s.attrs[a.Key] = a.Value.String()
	}
	s.parent, _ = ctx.Value(spanKey{}).(*recordedSpan)
	t.spans = append(t.spans, s)
	return context.WithValue(ctx, spanKey{}, s), s
}

func (s *recordedSpan) End(err error) { s.ended++; s.err = err }

func (t *recordingTracer) named(name string) *recordedSpan {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := len(t.spans) - 1; i >= 0; i-- {
		if t.spans[i].name == name {
			return t.spans[i]
		}
	}
	return nil
}

func (t *recordingTracer) reset() []*recordedSpan {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.spans
	t.spans = nil
	return out
}

// An instance with a Tracer reports a "{METHOD} {route}" span for each
// endpoint call, under any span in the request context, with a
// "handler {route}" span below it; both carry http.route, the route
// template. The handler span fails with a refusal while the endpoint span
// stays OK; a before hook's refusal fails the endpoint span; an internal
// error is reported without its text; a panic ends its spans; every span
// ends once; and an instance without a Tracer reports nothing.
func TestEndpointSpans(t *testing.T) {
	tracer := &recordingTracer{}
	plugin := auth.Plugin{ID: "probe", Endpoints: []auth.Endpoint{
		{Method: "GET", Path: "/probe/nested", Handler: func(c auth.EndpointContext) (any, error) {
			_, inner := tracer.Start(c.Request.Context(), "host work")
			inner.End(nil)
			return map[string]bool{"ok": true}, nil
		}},
		{Method: "GET", Path: "/probe/panic", Handler: func(auth.EndpointContext) (any, error) { panic("boom") }},
		{Method: "GET", Path: "/probe/internal", Handler: func(auth.EndpointContext) (any, error) {
			return nil, errors.New("driver: duplicate key value person@example.test")
		}},
	}}
	traced, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: new(bool),
		Tracer: tracer, Plugins: []auth.Plugin{plugin},
		SendResetPassword: func(context.Context, auth.MailLink) error { return nil },
		Hooks: auth.EndpointHooks{Before: []auth.EndpointHook{{
			Match: func(c *auth.HookContext) bool {
				return c.Path == "/sign-in/email" && strings.HasPrefix(fmt.Sprint(c.Body["email"]), "blocked@")
			},
			Run: func(*auth.HookContext) error {
				return &auth.APIError{Status: 403, Code: "BLOCKED", Message: "Blocked"}
			},
		}}}})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	call := func(h http.Handler, ctx context.Context, method, path, body string) int {
		t.Helper()
		r := httptest.NewRequest(method, "https://auth.example/api/auth"+path, strings.NewReader(body)).WithContext(ctx)
		r.Header.Set("Origin", "https://auth.example")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	call(plain, t.Context(), "POST", "/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`)
	if got := tracer.reset(); len(got) != 0 {
		t.Fatal("an instance without a Tracer reported spans", got)
	}
	// A host span in the request context is the parent.
	hostCtx, host := tracer.Start(t.Context(), "host request")
	if code := call(traced, hostCtx, "POST", "/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`); code != 200 {
		t.Fatal("sign-up answered", code)
	}
	endpoint, handler := tracer.named("POST /sign-up/email"), tracer.named("handler /sign-up/email")
	if endpoint == nil || handler == nil || endpoint.parent != host || handler.parent != endpoint || endpoint.attrs["http.route"] != "/sign-up/email" || handler.attrs["http.route"] != "/sign-up/email" || endpoint.err != nil || handler.err != nil {
		t.Fatalf("sign-up spans: endpoint %+v handler %+v", endpoint, handler)
	}
	host.End(nil)
	// A refused sign-in fails the handler span only.
	tracer.reset()
	if code := call(traced, t.Context(), "POST", "/sign-in/email", `{"email":"sam@example.test","password":"wrong password here"}`); code != 401 {
		t.Fatal("a wrong password answered", code)
	}
	endpoint, handler = tracer.named("POST /sign-in/email"), tracer.named("handler /sign-in/email")
	var refusal *auth.APIError
	if endpoint == nil || handler == nil || endpoint.err != nil || !errors.As(handler.err, &refusal) || refusal.Code != "INVALID_EMAIL_OR_PASSWORD" {
		t.Fatalf("a refused sign-in: endpoint %+v handler %+v", endpoint, handler)
	}
	// A before hook's refusal fails the endpoint span, and the handler never runs.
	tracer.reset()
	if code := call(traced, t.Context(), "POST", "/sign-in/email", `{"email":"blocked@example.test","password":"wrong password here"}`); code != 403 {
		t.Fatal("a blocked sign-in answered", code)
	}
	if endpoint = tracer.named("POST /sign-in/email"); endpoint == nil || !errors.As(endpoint.err, &refusal) || refusal.Code != "BLOCKED" || tracer.named("handler /sign-in/email") != nil {
		t.Fatalf("a hook refusal: endpoint %+v", endpoint)
	}
	// A parameterized route reports its template, never the token.
	tracer.reset()
	call(traced, t.Context(), "GET", "/reset-password/secret-reset-token?callbackURL=/done", "")
	for _, s := range tracer.reset() {
		for k, v := range s.attrs {
			if strings.Contains(s.name+k+v, "secret-reset-token") {
				t.Fatal("a span carried the reset token:", s.name, k, v)
			}
		}
		if s.attrs["http.route"] != "/reset-password/:token" {
			t.Fatalf("the reset route was reported as %+v", s)
		}
	}
	// Work the endpoint starts nests under its handler span.
	call(traced, t.Context(), "GET", "/probe/nested", "")
	if inner := tracer.named("host work"); inner == nil || inner.parent != tracer.named("handler /probe/nested") {
		t.Fatalf("the endpoint's own span is %+v", inner)
	}
	// An internal error is reported without its text.
	call(traced, t.Context(), "GET", "/probe/internal", "")
	if s := tracer.named("handler /probe/internal"); s == nil || s.err == nil || s.err.Error() != "auth: internal error" || tracer.named("GET /probe/internal").err == nil {
		t.Fatalf("an internal error was reported as %+v", s)
	}
	// A panic ends both spans and keeps unwinding.
	func() {
		defer func() { _ = recover() }()
		call(traced, t.Context(), "GET", "/probe/panic", "")
	}()
	if s := tracer.named("handler /probe/panic"); s == nil || s.err == nil || s.err.Error() != "auth: panic" || tracer.named("GET /probe/panic").ended != 1 {
		t.Fatalf("a panic was reported as %+v", s)
	}
	for _, s := range tracer.reset() {
		if s.ended != 1 {
			t.Fatalf("span %q ended %d times", s.name, s.ended)
		}
	}
}

// Endpoint hooks, plugin middleware and database hooks report their own
// spans under the endpoint's spans, with their type, route and source. A
// hook span has no children: work a hook starts nests under the endpoint
// span. OnRequest and OnResponse spans
// are siblings of the endpoint span, the latter with the response status.
// A direct Go call reports database hook spans under the caller's span and
// no endpoint span; a skipped write ends its span OK and a panicking hook
// fails it.
func TestHookSpans(t *testing.T) {
	tracer := &recordingTracer{}
	plugin := auth.Plugin{ID: "probe",
		OnRequest:  func(auth.RequestContext) error { return nil },
		OnResponse: func(*auth.ResponseContext) {},
		Middleware: []auth.Middleware{{Path: "/sign-up/email", Run: func(*auth.HookContext) error { return nil }}},
		Hooks: auth.EndpointHooks{After: []auth.EndpointHook{{
			Match: func(c *auth.HookContext) bool { return c.Path == "/sign-up/email" },
			Run: func(c *auth.HookContext) error {
				_, s := tracer.Start(c.Request.Context(), "hook work")
				s.End(nil)
				return nil
			},
		}}},
		DatabaseHooks: auth.DatabaseHooks{Session: auth.ModelHooks[auth.SessionRecord]{Create: auth.OperationHooks[auth.SessionRecord]{
			After: func(context.Context, auth.SessionRecord, *auth.HookContext) error { return nil },
		}}},
	}
	a, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: new(bool),
		Tracer: tracer, Plugins: []auth.Plugin{plugin},
		Hooks: auth.EndpointHooks{Before: []auth.EndpointHook{{
			Match: func(c *auth.HookContext) bool { return c.Path == "/sign-up/email" },
			Run:   func(*auth.HookContext) error { return nil },
		}}},
		DatabaseHooks: auth.DatabaseHooks{User: auth.ModelHooks[auth.UserRecord]{
			Create: auth.OperationHooks[auth.UserRecord]{Before: func(_ context.Context, u *auth.UserRecord, _ *auth.HookContext) error {
				if strings.HasPrefix(u.Email, "skip@") {
					return auth.ErrSkipWrite
				}
				return nil
			}},
			Update: auth.OperationHooks[auth.UserRecord]{Before: func(_ context.Context, u *auth.UserRecord, _ *auth.HookContext) error {
				if u.Name == "panic" {
					panic("hook")
				}
				return nil
			}},
		}}})
	if err != nil {
		t.Fatal(err)
	}
	hostCtx, host := tracer.Start(t.Context(), "host request")
	r := httptest.NewRequest("POST", "https://auth.example/api/auth/sign-up/email", strings.NewReader(`{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`)).WithContext(hostCtx)
	r.Header.Set("Origin", "https://auth.example")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	host.End(nil)
	if w.Code != 200 {
		t.Fatal("sign-up answered", w.Code, w.Body)
	}
	endpoint, handler := tracer.named("POST /sign-up/email"), tracer.named("handler /sign-up/email")
	want := map[string]map[string]string{
		"hook before /sign-up/email user":        {"auth.hook.type": "before", "http.route": "/sign-up/email", "auth.context": "user"},
		"hook after /sign-up/email plugin:probe": {"auth.hook.type": "after", "http.route": "/sign-up/email", "auth.context": "plugin:probe"},
		"middleware /sign-up/email probe":        {"auth.hook.type": "middleware", "http.route": "/sign-up/email", "auth.context": "plugin:probe"},
		"db create.before user":                  {"auth.hook.type": "create.before", "db.collection.name": "user", "auth.context": "user"},
		"db create.after session":                {"auth.hook.type": "create.after", "db.collection.name": "session", "auth.context": "plugin:probe"},
		"onRequest probe":                        {"auth.hook.type": "onRequest", "auth.context": "plugin:probe"},
		"onResponse probe":                       {"auth.hook.type": "onResponse", "auth.context": "plugin:probe", "http.response.status_code": "200"},
	}
	for name, attrs := range want {
		s := tracer.named(name)
		if s == nil || s.err != nil {
			t.Fatalf("span %q is %+v", name, s)
		}
		for k, v := range attrs {
			if s.attrs[k] != v {
				t.Errorf("span %q has %s=%q, want %q", name, k, s.attrs[k], v)
			}
		}
	}
	parents := map[string]*recordedSpan{
		"hook before /sign-up/email user":        endpoint,
		"hook after /sign-up/email plugin:probe": endpoint,
		"middleware /sign-up/email probe":        endpoint,
		"db create.before user":                  handler,
		"db create.after session":                handler,
		"onRequest probe":                        host.(*recordedSpan),
		"onResponse probe":                       host.(*recordedSpan),
		"hook work":                              endpoint,
		"POST /sign-up/email":                    host.(*recordedSpan),
	}
	for name, parent := range parents {
		if s := tracer.named(name); s == nil || s.parent != parent {
			t.Errorf("span %q has parent %+v", name, s.parent)
		}
	}
	// A direct Go call reports database hook spans under the caller's span only.
	tracer.reset()
	callerCtx, caller := tracer.Start(t.Context(), "caller")
	if _, err := a.SignUpEmail(callerCtx, auth.SignUpInput{Name: "Go", Email: "go@example.test", Password: "local fixture password"}, auth.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	caller.End(nil)
	if s := tracer.named("db create.before user"); s == nil || s.parent != caller {
		t.Fatalf("a direct call's hook span is %+v", s)
	}
	for _, s := range tracer.reset() {
		if strings.HasPrefix(s.name, "POST ") || strings.HasPrefix(s.name, "handler ") {
			t.Fatal("a direct call reported", s.name)
		}
	}
	// A skipped write ends its span OK.
	if _, err := a.SignUpEmail(t.Context(), auth.SignUpInput{Name: "Skip", Email: "skip@example.test", Password: "local fixture password"}, auth.RequestMeta{}); err == nil {
		t.Fatal("a skipped sign-up succeeded")
	}
	if s := tracer.named("db create.before user"); s == nil || s.err != nil || s.ended != 1 {
		t.Fatalf("a skipped write's span is %+v", s)
	}
	// A panicking hook fails its span.
	res, err := a.SignUpEmail(t.Context(), auth.SignUpInput{Name: "Pat", Email: "pat@example.test", Password: "local fixture password"}, auth.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	cookie := a.SessionCookie(res.Token, true)
	u := httptest.NewRequest("POST", "https://auth.example/api/auth/update-user", strings.NewReader(`{"name":"panic"}`))
	u.Header.Set("Origin", "https://auth.example")
	u.Header.Set("Content-Type", "application/json")
	u.AddCookie(cookie)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, u)
	if s := tracer.named("db update.before user"); w.Code != 500 || s == nil || s.err == nil || s.err.Error() != "auth: panic" {
		t.Fatalf("a panicking hook answered %d with span %+v", w.Code, s)
	}
}

type probeKey struct{}

// A span reports only what the client is shown: a refusal joined with a
// store error carries the refusal alone, an HTML error page its status, and
// an *APIError without an error status, which the client gets as a 500,
// fails the endpoint span as an internal error. A before hook that adds a
// context value passes it to the handler without moving later spans under
// its own, and after hooks see the request the handler changed.
func TestSpanErrorsAndRequestSharing(t *testing.T) {
	tracer := &recordingTracer{}
	var afterForm, handlerValue, hookForm, afterUser string
	plugin := auth.Plugin{ID: "probe",
		Endpoints: []auth.Endpoint{
			{Method: "GET", Path: "/probe/joined", Handler: func(auth.EndpointContext) (any, error) {
				return nil, errors.Join(&auth.APIError{Status: 500, Code: "FAILED", Message: "Failed"}, errors.New("driver: duplicate key value person@example.test"))
			}},
			{Method: "GET", Path: "/probe/page", Handler: func(auth.EndpointContext) (any, error) {
				return nil, &auth.HTMLError{Status: 401}
			}},
			{Method: "GET", Path: "/probe/statusless", Handler: func(auth.EndpointContext) (any, error) {
				return nil, &auth.APIError{Code: "HIDDEN", Message: "secret detail"}
			}},
			{Method: "GET", Path: "/probe/signup", Handler: func(c auth.EndpointContext) (any, error) {
				_ = c.Request.ParseForm()
				_, err := c.Auth.SignUpEmail(c.Request.Context(), auth.SignUpInput{Name: "Form", Email: "form@example.test", Password: "local fixture password"}, auth.RequestMeta{})
				return map[string]bool{"ok": err == nil}, err
			}},
			{Method: "GET", Path: "/probe/form", Handler: func(c auth.EndpointContext) (any, error) {
				handlerValue, _ = c.Request.Context().Value(probeKey{}).(string)
				_ = c.Request.ParseForm()
				return map[string]bool{"ok": true}, nil
			}},
		},
		Hooks: auth.EndpointHooks{
			Before: []auth.EndpointHook{{Match: func(c *auth.HookContext) bool { return c.Path == "/probe/form" }, Run: func(c *auth.HookContext) error {
				c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), probeKey{}, "from hook"))
				return nil
			}}},
			After: []auth.EndpointHook{{Match: func(c *auth.HookContext) bool { return c.Path == "/probe/form" }, Run: func(c *auth.HookContext) error {
				afterForm = c.Request.Form.Get("q")
				return nil
			}}, {Match: func(c *auth.HookContext) bool { return c.Path == "/probe/signup" }, Run: func(c *auth.HookContext) error {
				afterUser, _ = c.Request.Context().Value(probeKey{}).(string)
				_, s := tracer.Start(c.Request.Context(), "after work")
				s.End(nil)
				return nil
			}}},
		},
	}
	build := func(tracer auth.Tracer) *auth.Auth {
		a, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), RateLimit: new(bool), Tracer: tracer, Plugins: []auth.Plugin{plugin},
			EmailAndPassword: true,
			DatabaseHooks: auth.DatabaseHooks{User: auth.ModelHooks[auth.UserRecord]{Create: auth.OperationHooks[auth.UserRecord]{Before: func(_ context.Context, _ *auth.UserRecord, hc *auth.HookContext) error {
				if hc != nil {
					hookForm = hc.Request.Form.Get("q")
				}
				return nil
			}, After: func(_ context.Context, row auth.UserRecord, hc *auth.HookContext) error {
				// A database hook hands a value to the endpoint's after hooks.
				if hc != nil {
					hc.Request = hc.Request.WithContext(context.WithValue(hc.Request.Context(), probeKey{}, "user "+row.Email))
				}
				return nil
			}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := build(tracer)
	get := func(path string) int {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest("GET", "https://auth.example/api/auth"+path, nil))
		return w.Code
	}
	get("/probe/joined")
	if s := tracer.named("handler /probe/joined"); s == nil || s.err == nil || s.err.Error() != "Failed" || strings.Contains(s.err.Error(), "person@example.test") {
		t.Fatalf("a joined refusal was reported as %+v", s)
	}
	if code := get("/probe/page"); code != 401 || tracer.named("handler /probe/page").err == nil || tracer.named("handler /probe/page").err.Error() != "Unauthorized" || tracer.named("GET /probe/page").err != nil {
		t.Fatalf("an HTML error page answered %d with spans %+v %+v", code, tracer.named("handler /probe/page"), tracer.named("GET /probe/page"))
	}
	if code := get("/probe/statusless"); code != 500 || tracer.named("GET /probe/statusless").err == nil || tracer.named("handler /probe/statusless").err.Error() != "auth: internal error" {
		t.Fatalf("an APIError without a status answered %d with spans %+v %+v", code, tracer.named("handler /probe/statusless"), tracer.named("GET /probe/statusless"))
	}
	get("/probe/form?q=1")
	endpoint := tracer.named("GET /probe/form")
	if handler := tracer.named("handler /probe/form"); handler == nil || handler.parent != endpoint {
		t.Fatalf("a hook's context value moved the handler span under %+v", handler.parent)
	}
	if handlerValue != "from hook" || afterForm != "1" {
		t.Fatalf("the handler saw %q and the after hook the form value %q", handlerValue, afterForm)
	}
	// A database hook during the handler shares its request and span.
	if code := get("/probe/signup?q=2"); code != 200 || hookForm != "2" {
		t.Fatalf("a database hook during the handler answered %d and saw the form value %q", code, hookForm)
	}
	if s := tracer.named("db create.before user"); s == nil || s.parent != tracer.named("handler /probe/signup") {
		t.Fatalf("the database hook span is %+v", s)
	}
	// The after hook gets the value the database hook added, as without a
	// Tracer, and work it starts nests under the endpoint span.
	if afterUser != "user form@example.test" {
		t.Fatalf("the after hook read %q", afterUser)
	}
	if s := tracer.named("after work"); s == nil || s.parent != tracer.named("GET /probe/signup") {
		t.Fatalf("work an after hook started is %+v", s)
	}
	afterUser = ""
	a = build(nil)
	if code := get("/probe/signup"); code != 200 || afterUser != "user form@example.test" {
		t.Fatalf("without a Tracer the after hook answered %d and read %q", code, afterUser)
	}
}

// Work a handler leaves running that begins a span after the handler
// returns nests under the endpoint span, with or without hooks, while work
// it begins during the handler nests under the handler span.
func TestLateHandlerWorkSpans(t *testing.T) {
	for _, hooked := range []bool{false, true} {
		tracer := &recordingTracer{}
		var kept context.Context
		plugin := auth.Plugin{ID: "probe", Endpoints: []auth.Endpoint{{Method: "GET", Path: "/probe/late", Handler: func(c auth.EndpointContext) (any, error) {
			kept = c.Request.Context()
			_, s := tracer.Start(kept, "early work")
			s.End(nil)
			return map[string]bool{"ok": true}, nil
		}}}}
		if hooked {
			plugin.Hooks = auth.EndpointHooks{After: []auth.EndpointHook{{Run: func(*auth.HookContext) error { return nil }}}}
		}
		a, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), RateLimit: new(bool), Tracer: tracer, Plugins: []auth.Plugin{plugin}})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest("GET", "https://auth.example/api/auth/probe/late", nil))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		_, s := tracer.Start(kept, "late work")
		s.End(nil)
		endpoint, handler := tracer.named("GET /probe/late"), tracer.named("handler /probe/late")
		if early := tracer.named("early work"); early == nil || early.parent != handler {
			t.Fatalf("hooked %v: work during the handler nests under %+v", hooked, early)
		}
		if late := tracer.named("late work"); late == nil || late.parent != endpoint {
			t.Fatalf("hooked %v: work after the handler nests under %+v", hooked, late.parent)
		}
	}
}
