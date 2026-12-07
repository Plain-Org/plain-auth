package plainauth

import (
	"context"
	"errors"
	"log/slog"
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
// for success. The error's text is the error's own message only for errors
// the response shows, such as an *APIError; any other error is reported as
// "auth: internal error", and a panic as "auth: panic", so stored values in
// store or driver errors never reach a trace.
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
// write, a public error itself, and a fixed error otherwise.
func spanError(err error) error {
	switch {
	case err == nil || errors.Is(err, ErrSkipWrite):
		return nil
	case err == errSpanPanicked || publicError(err):
		return err
	}
	return errSpanInternal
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
