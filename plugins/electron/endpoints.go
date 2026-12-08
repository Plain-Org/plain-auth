package electron

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"
	"time"

	plainauth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/jsjson"
	"golang.org/x/oauth2"
)

func invalidToken(status int) error {
	return problem(status, "INVALID_TOKEN", "Invalid or expired token.")
}

// bodyString reads a required, non-empty string from the JSON body, adding
// another runtime's schema message for any problem to issues.
func bodyString(body map[string]any, name string, issues *[]string) string {
	v, present := body[name]
	s, isString := v.(string)
	switch {
	case !present:
		*issues = append(*issues, "[body."+name+"] Invalid input: expected string, received undefined")
	case !isString:
		*issues = append(*issues, "[body."+name+"] Invalid input: expected string, received "+jsjson.TypeName(v))
	case s == "":
		*issues = append(*issues, "[body."+name+"] Too small: expected string to have >=1 characters")
	}
	return s
}

// token exchanges a code and its PKCE verifier for a session of the app's
// own. The code is spent before any check, as another runtime spends it.
func (p *plugin) token(c plainauth.EndpointContext) (any, error) {
	var issues []string
	code := bodyString(c.Body, "token", &issues)
	state := bodyString(c.Body, "state", &issues)
	verifier := bodyString(c.Body, "code_verifier", &issues)
	if len(issues) > 0 {
		return nil, validation(strings.Join(issues, "; "))
	}
	store := c.Store().(Store)
	var value string
	find := func(ctx context.Context) (plainauth.VerificationRecord, error) {
		finder, ok := c.Store().(CodeFinder)
		if !ok {
			return plainauth.VerificationRecord{}, plainauth.ErrNotFound
		}
		id, stored, expires, err := finder.FindElectronCode(ctx, code, time.Now().UTC())
		if err != nil {
			return plainauth.VerificationRecord{}, err
		}
		var g grant
		_ = json.Unmarshal([]byte(stored), &g)
		return plainauth.VerificationRecord{ID: id, Identifier: "electron", UserID: g.UserID, ExpiresAt: expires}, nil
	}
	refused, err := c.SpendVerification(find, func(ctx context.Context) error {
		v, err := store.TakeElectronCode(ctx, code, time.Now().UTC())
		value = v
		return err
	})
	if err != nil {
		return nil, err
	}
	if refused {
		return nil, invalidToken(404)
	}
	var g *grant
	if json.Unmarshal([]byte(value), &g) != nil || g == nil {
		return nil, invalidToken(500)
	}
	switch {
	case subtle.ConstantTimeCompare([]byte(g.State), []byte(state)) != 1:
		return nil, problem(400, "STATE_MISMATCH", "state mismatch")
	case g.Challenge == "":
		return nil, problem(400, "MISSING_CODE_CHALLENGE", "missing code challenge")
	case subtle.ConstantTimeCompare([]byte(oauth2.S256ChallengeFromVerifier(verifier)), []byte(g.Challenge)) != 1:
		return nil, problem(400, "INVALID_CODE_VERIFIER", "Invalid code verifier")
	case g.Source == "" || g.UserID == "":
		return nil, invalidToken(404)
	}
	result, err := c.IssueSessionOr(problem(500, "FAILED_TO_CREATE_SESSION", "Failed to create session"), g.UserID,
		func(ctx context.Context, s plainauth.StoredSession) (plainauth.User, error) {
			return store.FinishElectronLogin(ctx, g.UserID, g.Source, s, time.Now().UTC())
		})
	if errors.Is(err, plainauth.ErrNotFound) {
		return nil, invalidToken(404)
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"token": result.Session.Token, "user": result.User}, nil
}

// initOAuthProxy starts a social sign-in in the system browser for the app
// and keeps its request in the transfer cookie for the callback. It starts
// the sign-in in process, where another runtime makes a request back to its
// own /sign-in/social.
func (p *plugin) initOAuthProxy(c plainauth.EndpointContext) (any, error) {
	// A sign-in start is never begun by another site's navigation.
	if c.Request.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return nil, problem(403, "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED", "Cross-site navigation login blocked. This request appears to be a CSRF attack.")
	}
	q := c.Request.URL.Query()
	switch n := len(q["provider"]); {
	case n == 0:
		return nil, validation("[query.provider] Invalid input: expected string, received undefined")
	case n > 1:
		return nil, validation("[query.provider] Invalid input: expected string, received array")
	case q.Get("provider") == "":
		return nil, validation("[query.provider] Too small: expected string to have >=1 characters")
	case len(q["callbackURL"]) > 1:
		return nil, validation("[query.callbackURL] Invalid input: expected string, received array")
	}
	t, err := p.parse(q)
	if err != nil {
		return nil, err
	}
	target, err := c.BeginSocialSignIn(q.Get("provider"), q.Get("callbackURL"))
	if err != nil {
		return nil, err
	}
	t.Provider = q.Get("provider")
	c.ResponseHeader.Add("Set-Cookie", c.Auth.SignedCookie(transferCookie, t.encode(), p.codeSeconds()).String())
	return plainauth.Redirect(target), nil
}

// transferUser hands the browser's signed-in user to the app: it mints a
// code for the current session.
func (p *plugin) transferUser(c plainauth.EndpointContext) (any, error) {
	callback := ""
	if v, present := c.Body["callbackURL"]; present {
		s, ok := v.(string)
		if !ok {
			return nil, validation("[body.callbackURL] Invalid input: expected string, received " + jsjson.TypeName(v))
		}
		callback = s
	}
	session, err := c.RequireSession()
	if err != nil {
		return nil, err
	}
	if err := session.Session.RequireOwner(); err != nil {
		return nil, err
	}
	if guest(session.User) {
		return nil, problem(403, "ANONYMOUS_USER", "An anonymous user cannot be handed to the app")
	}
	t, err := p.parse(c.Request.URL.Query())
	if err != nil {
		return nil, err
	}
	code, err := p.mint(c, session, t)
	if err != nil {
		return nil, err
	}
	var url any
	if callback != "" {
		url = callback
	}
	return map[string]any{"url": url, "redirect": callback != "", "electron_authorization_code": code}, nil
}
