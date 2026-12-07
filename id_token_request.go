package plainauth

import (
	"context"
	"net/http"
)

// idTokenRequestKey carries the request a directly submitted token came with.
type idTokenRequestKey struct{}

// IDTokenRequestFrom returns a copy, without its body, of the request that
// submitted the ID token or access token being verified. It is set for
// OAuthProvider.VerifyIDToken and VerifyAccessToken during a direct
// sign-in, a link and a One Tap sign-in, so a verifier can choose the
// audience from a header such as x-platform, as another runtime passes its
// verifier the request. The headers are the client's: use them only to
// choose what to verify, never as proof of identity.
func IDTokenRequestFrom(ctx context.Context) (*http.Request, bool) {
	r, ok := ctx.Value(idTokenRequestKey{}).(*http.Request)
	if !ok || r == nil {
		return nil, false
	}
	return r.Clone(r.Context()), true
}

// withIDTokenRequest returns ctx carrying a body-free copy of r for a token
// verifier.
func withIDTokenRequest(ctx context.Context, r *http.Request) context.Context {
	return context.WithValue(ctx, idTokenRequestKey{}, accountObserverRequest(ctx, r))
}
