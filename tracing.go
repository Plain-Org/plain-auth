package plainauth

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
)

// Tracer starts spans for an auth instance, such as an OpenTelemetry tracer
// wrapped by the integrations/otelauth module. It is experimental: span
// names and attributes may change.
type Tracer interface {
	// Start begins a span named name as a child of any span in ctx, and
	// returns a context that carries it.
	Start(ctx context.Context, name string, attrs ...slog.Attr) (context.Context, Span)
}

// Span is a span a Tracer started. End is called exactly once, with nil
// for success. A failure is reported as what the response shows the client,
// such as a copy of the *APIError it answers with, never the error chain
// behind it; any other error is reported as "auth: internal error", and a
// panic as "auth: panic", so stored values in store or driver errors never
// reach a trace.
type Span interface {
	End(err error)
}

// Span attribute names. The OpenTelemetry names are standard; the others
// carry this library's own prefix.
const (
	attrRoute    = "http.route"
	attrStatus   = "http.response.status_code"
	attrHookType = "auth.hook.type"
	attrContext  = "auth.context"
	attrModel    = "db.collection.name"
)

var (
	errSpanPanicked = errors.New("auth: panic")
	errSpanInternal = errors.New("auth: internal error")
)

// spanError is the error a span ends with: nil for success or a skipped
// write, a copy of what the client is shown, or a fixed error otherwise.
func spanError(err error) error {
	switch {
	case err == nil || errors.Is(err, ErrSkipWrite):
		return nil
	case err == errSpanPanicked:
		return err
	}
	if shown := shownError(err); shown != nil {
		return shown
	}
	return errSpanInternal
}

// shownError returns a fresh copy of the error writeAuthError answers err
// with, in the same order, or nil when the client gets a generic 500.
func shownError(err error) error {
	var status interface{ statusOnlyCode() int }
	if errors.As(err, &status) {
		return StatusOnlyError(status.statusOnlyCode())
	}
	var page *HTMLError
	if errors.As(err, &page) && page.Status >= 400 && page.Status <= 599 {
		return &HTMLError{Status: page.Status}
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) && oauthErr.Status >= 400 && oauthErr.Status <= 599 {
		return &OAuthError{Status: oauthErr.Status, Code: oauthErr.Code, Description: oauthErr.Description}
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr != nil && apiErr.Status >= 400 && apiErr.Status <= 599 {
		return &APIError{Status: apiErr.Status, Code: apiErr.Code, Message: apiErr.Message}
	}
	return nil
}

// traced runs fn inside a span when a Tracer is set and returns fn's error.
// A panic ends the span with errSpanPanicked and keeps unwinding.
func (a *Auth) traced(ctx context.Context, name string, attrs []slog.Attr, fn func(context.Context) error) error {
	if a.opts.Tracer == nil {
		return fn(ctx)
	}
	ctx, span := a.opts.Tracer.Start(ctx, name, attrs...)
	err := errSpanPanicked
	defer func() { span.End(spanError(err)) }()
	err = fn(ctx)
	return err
}

// handlerContext is the context a handler span runs in: the tracer's
// context, and once the handler returns, the context from before the span.
// Values the handler or its hooks add on top of it stay visible, while
// lookups that reach this layer, the tracer's own entries among them,
// answer as before the span. Nothing is compared, so any value type works.
// Work the handler leaves running therefore nests a span it begins later
// under the endpoint span, where another runtime keeps it under the
// handler's: one context serves that work and the after hooks.
type handlerContext struct {
	context.Context
	before context.Context
	ended  atomic.Bool
}

func (h *handlerContext) Value(key any) any {
	if h.ended.Load() {
		return h.before.Value(key)
	}
	return h.Context.Value(key)
}
