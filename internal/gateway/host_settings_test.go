// Every data-plane setting either applies to a host program's gateway or is
// refused by name when the gateway is embedded.

package gateway

import (
	"reflect"
	"slices"
	"testing"
)

func TestHostSettingsAppliedOrRefused(t *testing.T) {
	t.Parallel()
	// data.listen is required and documented as never bound.
	applied := []string{"listen", "max_body_bytes", "max_header_bytes", "max_in_flight", "http2", "ipv6_rate_prefix",
		"trusted_proxies", "read_header_timeout", "read_timeout", "write_timeout", "idle_timeout"}
	typ := reflect.TypeFor[dataSettings]()
	for i := range typ.NumField() {
		var data dataSettings
		field := reflect.ValueOf(&data).Elem().Field(i)
		if field.Kind() == reflect.Pointer {
			field.Set(reflect.New(field.Type().Elem()))
		}
		if field.Kind() == reflect.Slice {
			field.Set(reflect.MakeSlice(field.Type(), 1, 1))
		}
		if field.Kind() == reflect.Bool {
			field.SetBool(true)
		}
		if field.Kind() == reflect.String {
			field.SetString("set")
		}
		if field.IsZero() {
			t.Fatalf("no value for %s", typ.Field(i).Name)
		}
		name := typ.Field(i).Tag.Get("json")
		refused := slices.Equal(hostIgnored(data), []string{"data." + name})
		if refused == slices.Contains(applied, name) {
			t.Errorf("data.%s: refused %v, applies to a host %v; want exactly one", name, refused, !refused)
		}
	}
}
