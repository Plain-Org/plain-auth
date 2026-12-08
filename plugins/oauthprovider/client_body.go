package oauthprovider

import (
	"net/url"
	"strconv"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/jsjson"
)

// clientBodyIssues checks the members of a /oauth2/create-client body, or
// of an /oauth2/update-client body's update, as another runtime's body
// schema does, and lists every issue in its form. Absent members pass, and
// the registration rules judge the values afterwards. prefix is "body." or
// "body.update.".
func clientBodyIssues(body map[string]any, prefix string, create bool) []string {
	var issues []string
	add := func(path, message string) { issues = append(issues, "["+prefix+path+"] "+message) }
	typeIssue := func(path, want string, value any) {
		add(path, "Invalid input: expected "+want+", received "+jsjson.TypeName(value))
	}
	str := func(name string) {
		if v, ok := body[name]; ok {
			if _, isString := v.(string); !isString {
				typeIssue(name, "string", v)
			}
		}
	}
	boolean := func(name string) {
		if v, ok := body[name]; ok {
			if _, isBool := v.(bool); !isBool {
				typeIssue(name, "boolean", v)
			}
		}
	}
	// list checks an array with at least one item and each item with check.
	list := func(name string, check func(path string, item any)) {
		v, ok := body[name]
		if !ok {
			return
		}
		items, isArray := v.([]any)
		if !isArray {
			typeIssue(name, "array", v)
			return
		}
		if len(items) == 0 {
			add(name, "Too small: expected array to have >=1 items")
		}
		for i, item := range items {
			check(name+"."+strconv.Itoa(i), item)
		}
	}
	redirect := func(path string, item any) {
		s, ok := item.(string)
		if !ok {
			typeIssue(path, "string", item)
			return
		}
		if problem := redirectSyntax(s); problem != "" {
			add(path, problem)
		}
	}
	nonEmpty := func(trim bool) func(string, any) {
		return func(path string, item any) {
			s, ok := item.(string)
			if !ok {
				typeIssue(path, "string", item)
				return
			}
			if trim {
				s = strings.TrimSpace(s)
			}
			if s == "" {
				add(path, "Too small: expected string to have >=1 characters")
			}
		}
	}

	list("redirect_uris", redirect)
	for _, name := range []string{"scope", "client_name", "client_uri", "logo_uri"} {
		str(name)
	}
	list("contacts", nonEmpty(false))
	for _, name := range []string{"tos_uri", "policy_uri", "software_id", "software_version", "software_statement"} {
		str(name)
	}
	list("post_logout_redirect_uris", redirect)
	if v, ok := body["backchannel_logout_uri"]; ok {
		redirect("backchannel_logout_uri", v)
		if s, isString := v.(string); isString && redirectSyntax(s) == "" {
			if u, err := url.Parse(s); err == nil && u.Scheme == "http" && !loopback(u.Hostname()) {
				add("backchannel_logout_uri", "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)")
			}
		}
	}
	boolean("backchannel_logout_session_required")
	if create {
		if v, ok := body["token_endpoint_auth_method"]; ok {
			nonEmpty(true)("token_endpoint_auth_method", v)
		}
	}
	if v, ok := body["application_type"]; ok && v != "web" && v != "native" {
		add("application_type", `Invalid option: expected one of "web"|"native"`)
	}
	if create {
		if v, ok := body["jwks"]; ok {
			set, isObject := v.(map[string]any)
			switch keys, present := set["keys"]; {
			case !isObject:
				typeIssue("jwks", "object", v)
			case !present:
				add("jwks.keys", "Invalid input: expected array, received undefined")
			default:
				sub := map[string]any{"keys": keys}
				issues = append(issues, clientKeyIssues(sub, prefix+"jwks.")...)
			}
		}
		str("jwks_uri")
	}
	list("grant_types", nonEmpty(true))
	list("response_types", func(path string, item any) {
		if item != "code" {
			add(path, `Invalid input: expected "code"`)
		}
	})
	if create {
		boolean("dpop_bound_access_tokens")
	}
	return issues
}

// clientKeyIssues checks a key set's keys: an array of at least one object.
func clientKeyIssues(set map[string]any, prefix string) []string {
	keys, isArray := set["keys"].([]any)
	if !isArray {
		return []string{"[" + prefix + "keys] Invalid input: expected array, received " + jsjson.TypeName(set["keys"])}
	}
	if len(keys) == 0 {
		return []string{"[" + prefix + "keys] Too small: expected array to have >=1 items"}
	}
	var issues []string
	for i, key := range keys {
		if _, isObject := key.(map[string]any); !isObject {
			issues = append(issues, "["+prefix+"keys."+strconv.Itoa(i)+"] Invalid input: expected record, received "+jsjson.TypeName(key))
		}
	}
	return issues
}

// clientBodyError joins the issues into one VALIDATION_ERROR, or returns nil.
func clientBodyError(issues []string) error {
	if len(issues) == 0 {
		return nil
	}
	return &auth.APIError{Status: 400, Code: "VALIDATION_ERROR", Message: strings.Join(issues, "; ")}
}
