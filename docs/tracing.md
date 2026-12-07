# Tracing

Set `Options.Tracer` to report spans for an auth instance's endpoints, endpoint hooks, plugin hooks and database hooks. Tracing is off by default. A nil `Tracer` reports nothing, and the setting affects only that instance. It is experimental: span names and attributes may change.

The root package has no tracing dependency. A `Tracer` starts a span under any span in the context and returns a context that carries it, and the span's `End` runs exactly once:

```go
type Tracer interface {
	Start(ctx context.Context, name string, attrs ...slog.Attr) (context.Context, plainauth.Span)
}

type Span interface {
	End(err error)
}
```

An OpenTelemetry adapter takes a few lines; a ready-made module is planned.

```go
type otelTracer struct{ t trace.Tracer }

func (o otelTracer) Start(ctx context.Context, name string, attrs ...slog.Attr) (context.Context, plainauth.Span) {
	kv := make([]attribute.KeyValue, 0, len(attrs))
	for _, a := range attrs {
		if a.Value.Kind() == slog.KindInt64 {
			kv = append(kv, attribute.Int64(a.Key, a.Value.Int64()))
		} else {
			kv = append(kv, attribute.String(a.Key, a.Value.String()))
		}
	}
	ctx, span := o.t.Start(ctx, name, trace.WithAttributes(kv...))
	return ctx, otelSpan{span}
}

type otelSpan struct{ s trace.Span }

func (o otelSpan) End(err error) {
	if err != nil {
		o.s.RecordError(err)
		o.s.SetStatus(codes.Error, err.Error())
	}
	o.s.End()
}

opts.Tracer = otelTracer{otel.Tracer("github.com/Plain-Org/plain-auth")}
```

## Spans

| Span | When | Attributes |
| --- | --- | --- |
| `{METHOD} {route}`, such as `POST /sign-up/email` | Each mounted endpoint call, around its hooks and handler | `http.route` |
| `handler {route}` | The endpoint itself, under the endpoint span | `http.route` |
| `hook before {route} {source}`, `hook after {route} {source}` | An endpoint hook whose `Match` accepts the call | `auth.hook.type`, `http.route`, `auth.context` |
| `middleware {pattern} {pluginId}` | A plugin middleware whose path matches | `auth.hook.type` (`middleware`), `http.route` (the pattern), `auth.context` |
| `onRequest {pluginId}`, `onResponse {pluginId}` | A plugin's `OnRequest` and `OnResponse`, beside the endpoint span | `auth.hook.type`, `auth.context`, and `http.response.status_code` on `onResponse` |
| `db {operation}.before {model}`, `db {operation}.after {model}` | A database hook, such as `db create.before user` | `auth.hook.type` (such as `create.before`), `db.collection.name`, `auth.context` |

`http.route` is the route template, such as `/reset-password/:token`, so a token in the path never reaches a span. `auth.context` is `user` for the host's hooks and `plugin:{id}` for a plugin's. Work an endpoint handler starts with its request context, database hooks included, nests under its handler span. Hook, middleware, `onRequest` and `onResponse` spans have no children: work a hook starts nests under the endpoint span, and a context value a hook adds to the request still reaches the handler. After hooks get the request as the handler and its database hooks left it, as they do without a `Tracer`; only the entries the tracer added for the handler span revert, so work an after hook starts also nests under the endpoint span, as does work the handler started that begins a span after it returns, with or without hooks. [Tests](../conformance/goapi/tracing_test.go) A direct Go call, such as `Auth.SignUpEmail`, reports only its database hook spans, under the caller's span.

A span ends with an error when its work fails. The endpoint span fails, as in another runtime, when a before hook refuses the call or the client gets a generic 500; a refusal from the endpoint itself, such as a wrong password, fails only the handler span. A span reports only what the response shows the client: a copy of the `*APIError` or `*OAuthError` it answers with, or the status of an HTML error page, never the error chain behind it. Any other error is reported as `auth: internal error` and a panic as `auth: panic`, because store and driver errors can quote stored values such as email addresses, and traces often leave the server. A database hook that skips its write with `ErrSkipWrite` ends its span without an error.

## Differences from another runtime

- Tracing is off until `Options.Tracer` is set, so the root module needs no tracing dependency and untraced instances do no extra work.
- The product-prefixed attributes are named `auth.hook.type` and `auth.context`.
- There is no `operation_id` attribute: the span name and `http.route` identify the operation.
- There are no `db {operation} {model}` spans for individual store operations. Go stores take high-level, transactional calls rather than create, find and update calls on a model, and the SQL store opens its own connections, so statement timing is not available yet.
- Database hook spans use `create`, `update` and `delete`, since Go database hooks run once per row.
- Plugin middleware spans are children of the endpoint span, since middleware runs as the first before hooks, and hook spans have no children.
- Work a handler leaves running, such as a mail it hands to `BackgroundTasks`, nests a span it begins after the handler returns under the endpoint span, where another runtime keeps it under the handler span: the same request context serves that work and the after hooks, which must not nest under the ended handler span.
- A request answered before routing, such as a rate-limited one, an origin-check failure, an unknown path or one `OnRequest` refuses, gets no endpoint span. A redirect ends its handler span without a status attribute.

[Tracing tests](../conformance/goapi/tracing_test.go)
