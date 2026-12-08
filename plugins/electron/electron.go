// Package electron serves desktop apps that use the released Electron
// client. A sign-in in the system browser that carries the app's client_id,
// state and PKCE challenge leaves a single-use code in a cookie the web page
// passes to the app's deep link; the app exchanges the code and its verifier
// at POST /electron/token for a session of its own.
package electron

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	plainauth "github.com/Plain-Org/plain-auth"
)

// Options configures the plugin. The zero value uses the defaults.
type Options struct {
	// ClientID is the client_id the app's requests carry. Default
	// "electron". Use the same value in both clients.
	ClientID string
	// CodeExpiresIn is how long a code lasts, and how long a sign-in start
	// that signs no one in at once keeps the app's request for the route
	// that completes it. Default 5 minutes.
	CodeExpiresIn time.Duration
	// RedirectCookieExpiresIn is how long the web page can read a new code
	// from the redirect cookie. Default 2 minutes.
	RedirectCookieExpiresIn time.Duration
	// CookiePrefix starts the redirect cookie's name, CookiePrefix + "." +
	// ClientID, which never takes a __Secure- prefix. Default "authn", the
	// server's default CookiePrefix. Give the web page's proxy client the
	// same.
	CookiePrefix string
}

type plugin struct {
	Options
	redirectCookie string
}

// transferCookie keeps the app's request across a sign-in that finishes on
// a later route, as another runtime names it.
const transferCookie = "transfer_token"

// finishes lists the routes, besides the sign-in starts, that issue a
// session for a sign-in in the browser; true marks those that finish a
// start and so may read the transfer cookie it left. One Tap and passkey
// sign-ins begin and end on their own route.
var finishes = map[string]bool{
	"/callback/:id": true, "/magic-link/verify": true, "/verify-email": true, "/email-otp/verify-email": true,
	"/two-factor/verify-totp": true, "/two-factor/verify-otp": true, "/two-factor/verify-backup-code": true,
	"/phone-number/verify": true, "/one-tap/callback": false, "/passkey/verify-authentication": false,
}

// clearsOnly lists the sign-in starts whose sign-in never reaches the app,
// a guest's, an enterprise one or a popup's: they keep no request and clear
// a pending one, so a later sign-in cannot spend it.
var clearsOnly = map[string]bool{"/sign-in/anonymous": true, "/sign-in/sso": true, "/oauth-popup/start": true}

// isStart reports a sign-in or sign-up start that may keep the app's
// request.
func isStart(path string) bool {
	return !clearsOnly[path] && (strings.HasPrefix(path, "/sign-in/") || strings.HasPrefix(path, "/sign-up/"))
}

func guest(u plainauth.User) bool { return u.IsAnonymous != nil && *u.IsAnonymous }

// New returns the plugin. List it after the other plugins, so its after
// hook sees the response they leave. The store must implement Store.
func New(o Options) (plainauth.Plugin, error) {
	o.ClientID = cmp.Or(o.ClientID, "electron")
	o.CodeExpiresIn = cmp.Or(o.CodeExpiresIn, 5*time.Minute)
	o.RedirectCookieExpiresIn = cmp.Or(o.RedirectCookieExpiresIn, 2*time.Minute)
	o.CookiePrefix = cmp.Or(o.CookiePrefix, "authn")
	name := o.CookiePrefix + "." + o.ClientID
	lower := strings.ToLower(name)
	switch {
	case (&http.Cookie{Name: name, Value: "v"}).Valid() != nil:
		return plainauth.Plugin{}, errors.New("electron: CookiePrefix and ClientID must make a valid cookie name")
	case strings.HasPrefix(lower, "__secure-") || strings.HasPrefix(lower, "__host-"):
		// The web page deletes the cookie with document.cookie and no
		// Secure flag, which cannot clear a prefixed cookie.
		return plainauth.Plugin{}, errors.New("electron: the redirect cookie name must not start with __Secure- or __Host-")
	case o.CodeExpiresIn < time.Second || o.RedirectCookieExpiresIn < time.Second:
		return plainauth.Plugin{}, errors.New("electron: CodeExpiresIn and RedirectCookieExpiresIn must be at least one second")
	}
	p := &plugin{Options: o, redirectCookie: name}
	return plainauth.Plugin{ID: "electron",
		Endpoints: []plainauth.Endpoint{
			{Method: http.MethodPost, Path: "/electron/token", Handler: p.token},
			{Method: http.MethodGet, Path: "/electron/init-oauth-proxy", Handler: p.initOAuthProxy, RateLimit: &plainauth.RateLimitRule{Max: 3, Window: 10 * time.Second}},
			{Method: http.MethodPost, Path: "/electron/transfer-user", Handler: p.transferUser},
		},
		Hooks: plainauth.EndpointHooks{After: []plainauth.EndpointHook{{
			Match: func(c *plainauth.HookContext) bool {
				_, ok := finishes[c.Path]
				return ok || isStart(c.Path) || clearsOnly[c.Path]
			},
			Run: p.afterSignIn,
		}}},
		ValidateStore: func(s plainauth.Store) error {
			if _, ok := s.(Store); !ok {
				return errors.New("electron: the store must implement electron.Store; adapters/sqlstore does")
			}
			return nil
		},
		ValidateVerificationStore: func(s plainauth.Store, hooks plainauth.VerificationHookSet) error {
			if _, ok := s.(CodeFinder); hooks.Delete && !ok {
				return errors.New("auth: verification delete hooks with the electron plugin require a store implementing FindElectronCode")
			}
			return nil
		},
	}, nil
}

// transfer is the app's request a sign-in carries: its state and PKCE
// challenge, and, in the transfer cookie, the account its start named, so
// that only the sign-in it began can spend it: the email, username or phone
// number it was for, or the social provider.
type transfer struct {
	State     string `json:"state"`
	Challenge string `json:"code_challenge"`
	Email     string `json:"email,omitempty"`
	Username  string `json:"username,omitempty"`
	Phone     string `json:"phoneNumber,omitempty"`
	Provider  string `json:"provider,omitempty"`
}

func problem(status int, code, message string) error {
	return &plainauth.APIError{Status: status, Code: code, Message: message}
}

func validation(message string) error { return problem(400, "VALIDATION_ERROR", message) }

// parse reads the app's client_id, state and code_challenge from q, in the
// order another runtime checks them: presence, the client, then each value.
func (p *plugin) parse(q url.Values) (transfer, error) {
	var issues []string
	for _, name := range []string{"client_id", "state", "code_challenge"} {
		switch n := len(q[name]); {
		case n == 0:
			issues = append(issues, "[query."+name+"] Invalid input: expected string, received undefined")
		case n > 1:
			issues = append(issues, "[query."+name+"] Invalid input: expected string, received array")
		}
	}
	if len(issues) > 0 {
		return transfer{}, validation(strings.Join(issues, "; "))
	}
	if q.Get("client_id") != p.ClientID {
		return transfer{}, problem(400, "INVALID_CLIENT_ID", "Invalid client ID")
	}
	return checkTransfer(transfer{State: q.Get("state"), Challenge: q.Get("code_challenge")})
}

// startOf records the account a start names in the request it keeps: the
// social provider, the username, the phone number or the email. It reports
// false for a start that names none, which keeps nothing.
func startOf(c *plainauth.HookContext, t transfer) (transfer, bool) {
	switch c.Path {
	case "/sign-in/social":
		t.Provider, _ = c.Body["provider"].(string)
	case "/sign-in/username":
		t.Username, _ = c.Body["username"].(string)
	case "/sign-in/phone-number":
		t.Phone, _ = c.Body["phoneNumber"].(string)
	default:
		t.Email, _ = c.Body["email"].(string)
	}
	return t, t.Provider != "" || t.Username != "" || t.Phone != "" || t.Email != ""
}

// finishedBy reports whether a response that issued source's session on
// this route finishes the start t was kept for: a callback from the
// provider it named, or a sign-in of the account it named, by email,
// username (ignoring case, as the stored username is normalized) or phone
// number; a second factor proved during a sign-in; and a new session rather
// than one the browser already had. Another runtime spends a pending
// request on any sign-in in the browser; binding it is a safety difference.
func finishedBy(c *plainauth.HookContext, source *plainauth.SessionResult, t transfer) bool {
	u := source.User
	switch {
	case t.Provider != "":
		if c.Path != "/callback/:id" || c.Params["id"] != t.Provider {
			return false
		}
	case t.Email != "":
		if !strings.EqualFold(u.Email, t.Email) {
			return false
		}
	case t.Username != "":
		if u.UsernameFields == nil || u.Username == nil || !strings.EqualFold(*u.Username, t.Username) {
			return false
		}
	case t.Phone != "":
		if u.PhoneNumberFields == nil || u.PhoneNumber == nil || *u.PhoneNumber != t.Phone {
			return false
		}
	default:
		return false
	}
	if strings.HasPrefix(c.Path, "/two-factor/") {
		if _, err := c.Request.Cookie(c.Auth.Cookie("two_factor", "", -1).Name); err != nil {
			return false
		}
	}
	if current, ok := c.Auth.SignedCookieValue(c.Request, "session_token"); ok && current == source.Session.Token {
		return false
	}
	return true
}

// checkTransfer checks a state and challenge: present, a state of at most
// 256 bytes of UTF-8, and an S256 challenge.
func checkTransfer(t transfer) (transfer, error) {
	switch {
	case t.State == "":
		return t, problem(400, "MISSING_STATE", "state is required")
	case t.Challenge == "":
		return t, problem(400, "MISSING_PKCE", "pkce is required")
	case len(t.State) > 256 || !utf8.ValidString(t.State):
		return t, validation("[query.state] Too big: expected string to have <=256 characters")
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(t.Challenge); err != nil || len(raw) != 32 {
		return t, validation("[query.code_challenge] Invalid code challenge")
	}
	return t, nil
}

// encode is the transfer cookie's value: base64url JSON, which survives the
// signed cookie's escaping.
func (t transfer) encode() string {
	raw, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeTransfer(v string) (transfer, error) {
	raw, err := base64.RawURLEncoding.DecodeString(v)
	var t transfer
	if err != nil || json.Unmarshal(raw, &t) != nil {
		return t, errors.New("electron: invalid transfer cookie")
	}
	return checkTransfer(t)
}

func (p *plugin) codeSeconds() int { return int(p.CodeExpiresIn / time.Second) }

// afterSignIn leaves the app's request in the transfer cookie on a sign-in
// start that signs no one in yet, and mints a code for the session a
// response issues, from the request's own query or, on a route that
// finishes a start, from the transfer cookie.
func (p *plugin) afterSignIn(c *plainauth.HookContext) error {
	t, terr := p.parse(c.Request.URL.Query())
	expired := c.Auth.Cookie(transferCookie, "", -1)
	_, missing := c.Request.Cookie(expired.Name)
	pending := missing == nil
	var source *plainauth.SessionResult
	if c.Err == nil {
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		source = s
	}
	if clearsOnly[c.Path] {
		if pending {
			c.SetCookie(expired)
		}
		return nil
	}
	if source == nil {
		// A start keeps the app's request, even when it answers with an
		// error such as an unverified email, as another runtime does.
		if isStart(c.Path) {
			if kept, named := startOf(c, t); terr == nil && named {
				c.SetCookie(c.Auth.SignedCookie(transferCookie, kept.encode(), p.codeSeconds()))
			} else if pending {
				c.SetCookie(expired)
			}
		}
		return nil
	}
	if pending {
		c.SetCookie(expired)
		if terr != nil && finishes[c.Path] {
			if v, ok := c.Auth.SignedCookieValue(c.Request, transferCookie); ok {
				if t, terr = decodeTransfer(v); terr == nil && !finishedBy(c, source, t) {
					terr = errors.New("electron: the transfer belongs to another sign-in")
				}
			}
		}
	}
	// A guest is never handed to the app.
	if terr != nil || guest(source.User) {
		return nil
	}
	code, err := p.mint(c.EndpointContext, source, t)
	if err != nil {
		return err
	}
	c.AddResultField("electron_authorization_code", code)
	return nil
}

// grant is a code's stored value, in another runtime's format.
type grant struct {
	UserID    string `json:"userId"`
	Source    string `json:"sourceSessionTokenHash"`
	Challenge string `json:"codeChallenge"`
	State     string `json:"state"`
}

// mint stores a code bound to src's session and t, and hands it to the web
// page in the redirect cookie.
func (p *plugin) mint(c plainauth.EndpointContext, src *plainauth.SessionResult, t transfer) (string, error) {
	code := rand.Text()
	now := time.Now().UTC().Truncate(time.Millisecond)
	expires := now.Add(p.CodeExpiresIn)
	value, err := json.Marshal(grant{UserID: src.User.ID, Source: SessionTokenHash(src.Session.Token), Challenge: t.Challenge, State: t.State})
	if err != nil {
		return "", err
	}
	// A declined create still hands out the code, which redeems nothing.
	if _, err := c.CreateVerification(plainauth.VerificationRecord{ID: RecordID(code), Identifier: "electron", UserID: src.User.ID, ExpiresAt: expires},
		func(ctx context.Context) error {
			return c.Store().(Store).SaveElectronCode(ctx, code, string(value), now, expires)
		}); err != nil {
		return "", err
	}
	token, err := json.Marshal(struct {
		Identifier string `json:"identifier"`
		State      string `json:"state"`
	}{code, t.State})
	if err != nil {
		return "", err
	}
	ck := c.Auth.SessionCookie("", false)
	ck.Name, ck.Value, ck.Path, ck.HttpOnly = p.redirectCookie, base64.URLEncoding.EncodeToString(token), "/", false
	ck.MaxAge, ck.Expires = int(p.RedirectCookieExpiresIn/time.Second), time.Time{}
	c.ResponseHeader.Add("Set-Cookie", ck.String())
	return code, nil
}
