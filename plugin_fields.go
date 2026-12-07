package plainauth

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Plain-Org/plain-auth/internal/sessionfields"
)

// UserFields returns the user fields an instance built from o has: the
// host's UserAdditionalFields and those its plugins declare, normalized.
// Open the store with them, for example through
// sqlstore.OpenWithAdditionalFields, and leave UserAdditionalFields as the
// host's own; New merges the plugins' fields itself.
func (o Options) UserFields() (map[string]UserField, error) {
	merged, err := addPluginFields("user", o.UserAdditionalFields, o.Plugins, func(p Plugin) map[string]UserField { return p.UserAdditionalFields })
	if err != nil {
		return nil, err
	}
	if merged, err = sessionfields.NormalizeUser(merged); err != nil {
		return nil, err
	}
	// A field must not also be a plugin's stored user field.
	if _, err = trustedProfileSchema(merged, o.Plugins); err != nil {
		return nil, err
	}
	return merged, nil
}

// SessionFields returns the session fields an instance built from o has:
// the host's SessionAdditionalFields and those its plugins declare,
// normalized.
func (o Options) SessionFields() (map[string]SessionField, error) {
	merged, err := addPluginFields("session", o.SessionAdditionalFields, o.Plugins, func(p Plugin) map[string]SessionField { return p.SessionAdditionalFields })
	if err != nil {
		return nil, err
	}
	return sessionfields.Normalize(merged)
}

// addPluginFields copies host and adds each plugin's fields in plugin
// order, refusing a name that is already declared, since another runtime
// lets a later declaration replace an earlier one inconsistently.
func addPluginFields[F any](model string, host map[string]F, plugins []Plugin, of func(Plugin) map[string]F) (map[string]F, error) {
	merged := maps.Clone(host)
	for _, p := range plugins {
		fields := of(p)
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			if _, taken := merged[name]; taken {
				return nil, fmt.Errorf("auth: plugin %q declares %s field %q, which is already declared", p.ID, model, name)
			}
			if merged == nil {
				merged = make(map[string]F)
			}
			merged[name] = fields[name]
		}
	}
	return merged, nil
}
