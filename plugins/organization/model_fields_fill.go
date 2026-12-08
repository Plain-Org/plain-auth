package organization

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
)

var modelTypes = map[reflect.Type]string{
	reflect.TypeFor[Organization](): OrganizationModel,
	reflect.TypeFor[Member]():       MemberModel,
	reflect.TypeFor[Invitation]():   InvitationModel,
	reflect.TypeFor[Team]():         TeamModel,
}

// fieldFiller reads the stored additional fields of the models in a
// response or a hook argument.
type fieldFiller struct {
	reader ModelFieldReader
	fields ModelFields
}

// fill sets the AdditionalFields of every organization model reachable from
// v to the stored readable values of its row, as another runtime returns
// each record with its additional fields. A model whose row is not stored,
// such as one about to be created or one just deleted, keeps a copy of the
// readable values it carries. fill returns v, or a copy when v itself is a
// model value that cannot be changed in place.
func (f *fieldFiller) fill(ctx context.Context, v any) (any, error) {
	return f.fillFor(ctx, v, false)
}

// fillFor fills v for a response, or for a hook, which also receives the
// Hidden values of a record not saved yet, as another runtime's hooks
// receive the request's fields. A stored record is read without them in
// both cases, as that runtime reads it.
func (f *fieldFiller) fillFor(ctx context.Context, v any, hook bool) (any, error) {
	if f == nil || v == nil {
		return v, nil
	}
	walk := modelWalk{found: make(map[string][]reflect.Value)}
	value, replaced := walk.visit(reflect.ValueOf(v), 0)
	for model, rows := range walk.found {
		if len(Options{AdditionalFields: f.fields}.modelDefs(model)) == 0 {
			continue
		}
		var ids []string
		for _, row := range rows {
			if id := row.FieldByName("ID").String(); id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		stored, err := f.reader.OrganizationModelFieldValues(ctx, model, ids)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			field := row.FieldByName("AdditionalFields")
			values, ok := stored[row.FieldByName("ID").String()]
			if !ok {
				values = field.Interface().(map[string]any)
				if !hook {
					values = f.readable(model, values)
				}
			}
			if values != nil {
				values = cloneFieldValues(values)
			}
			field.Set(reflect.ValueOf(values))
		}
	}
	// Inner copies are written back before the copies that hold them.
	for _, write := range walk.writes {
		write()
	}
	if replaced {
		return value.Interface(), nil
	}
	return v, nil
}

// readable keeps the values of fields that responses return.
func (f *fieldFiller) readable(model string, values map[string]any) map[string]any {
	if values == nil {
		return nil
	}
	defs := Options{AdditionalFields: f.fields}.modelDefs(model)
	out := make(map[string]any, len(values))
	for name, value := range values {
		if def, ok := defs[name]; ok && !def.Hidden {
			out[name] = value
		}
	}
	return out
}

// filled returns a trusted call's result with the stored additional fields
// of the models it holds.
func filled[T any](ctx context.Context, f *fieldFiller, v T, err error) (T, error) {
	if err != nil {
		return v, err
	}
	if _, err := f.fill(ctx, v); err != nil {
		var zero T
		return zero, err
	}
	return v, nil
}

var (
	contextType = reflect.TypeFor[context.Context]()
	errorType   = reflect.TypeFor[error]()
)

// fillHooks wraps each hook whose argument can hold a model, so that host
// code receives the models with their additional fields.
func (o *Options) fillHooks(f *fieldFiller) {
	v := reflect.ValueOf(o).Elem()
	for i := range v.NumField() {
		hook, t := v.Field(i), v.Field(i).Type()
		if !v.Type().Field(i).IsExported() || t.Kind() != reflect.Func || hook.IsNil() || t.NumIn() != 2 || t.In(0) != contextType ||
			t.NumOut() == 0 || t.Out(t.NumOut()-1) != errorType || !holdsModel(t.In(1), 0) {
			continue
		}
		call := reflect.ValueOf(hook.Interface())
		hook.Set(reflect.MakeFunc(t, func(args []reflect.Value) []reflect.Value {
			ctx, _ := args[0].Interface().(context.Context)
			if ctx == nil {
				ctx = context.Background()
			}
			arg := reflect.New(t.In(1))
			arg.Elem().Set(args[1])
			if _, err := f.fillFor(ctx, arg.Interface(), true); err != nil {
				out := make([]reflect.Value, t.NumOut())
				for j := range out {
					out[j] = reflect.Zero(t.Out(j))
				}
				out[len(out)-1] = reflect.ValueOf(&err).Elem()
				return out
			}
			return call.Call([]reflect.Value{args[0], arg.Elem()})
		}))
	}
}

// modelWalk finds the models reachable from a value. A model inside a map
// entry or an interface cannot be changed in place, so the walk changes a
// copy and writes it back once the models are filled.
type modelWalk struct {
	found  map[string][]reflect.Value
	writes []func()
}

// visit records each model struct reachable from v. A struct or array that
// cannot be set in place is copied, and the copy is returned with true so
// the caller writes it back.
func (w *modelWalk) visit(v reflect.Value, depth int) (reflect.Value, bool) {
	if depth > 32 {
		return v, false
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			w.visit(v.Elem(), depth+1)
		}
	case reflect.Interface:
		if !v.IsNil() {
			return w.visit(v.Elem(), depth+1)
		}
	case reflect.Struct, reflect.Array:
		if !v.CanSet() {
			if !holdsModel(v.Type(), 0) {
				return v, false
			}
			c := reflect.New(v.Type()).Elem()
			c.Set(v)
			w.visit(c, depth)
			return c, true
		}
		if v.Kind() == reflect.Array {
			w.elements(v, depth)
			return v, false
		}
		if model, ok := modelTypes[v.Type()]; ok {
			w.found[model] = append(w.found[model], v)
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				field := v.Field(i)
				if c, replaced := w.visit(field, depth+1); replaced {
					w.writes = append(w.writes, func() { field.Set(c) })
				}
			}
		}
	case reflect.Slice:
		w.elements(v, depth)
	case reflect.Map:
		if !holdsModel(v.Type().Elem(), 0) {
			return v, false
		}
		for _, key := range v.MapKeys() {
			if c, replaced := w.visit(v.MapIndex(key), depth+1); replaced {
				w.writes = append(w.writes, func() { v.SetMapIndex(key, c) })
			}
		}
	}
	return v, false
}

func (w *modelWalk) elements(v reflect.Value, depth int) {
	if !holdsModel(v.Type().Elem(), 0) {
		return
	}
	for i := range v.Len() {
		element := v.Index(i)
		if c, replaced := w.visit(element, depth+1); replaced {
			w.writes = append(w.writes, func() { element.Set(c) })
		}
	}
}

// holdsModel reports whether a value of type t can reach a model.
func holdsModel(t reflect.Type, depth int) bool {
	if depth > 8 {
		return true
	}
	switch t.Kind() {
	case reflect.Interface:
		return true
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return holdsModel(t.Elem(), depth+1)
	case reflect.Struct:
		if _, ok := modelTypes[t]; ok {
			return true
		}
		for i := range t.NumField() {
			if t.Field(i).IsExported() && holdsModel(t.Field(i).Type, depth+1) {
				return true
			}
		}
	}
	return false
}

// cloneFieldValues copies values so that host code holding one copy cannot
// change another.
func cloneFieldValues(values map[string]any) map[string]any {
	out := maps.Clone(values)
	for name, value := range out {
		if raw, ok := value.(json.RawMessage); ok {
			out[name] = json.RawMessage(bytes.Clone(raw))
		}
	}
	return out
}
