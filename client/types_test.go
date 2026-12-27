package client

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/servers"
	"github.com/wzshiming/bored/internal/ways"
)

// shape is what t is as JSON: the shapes of the fields of a struct by their names, those of an embedded one among them,
// that of the items of a list, or the kind. A time is a text.
func shape(t reflect.Type) any {
	switch {
	case t == reflect.TypeFor[time.Time]():
		return reflect.String
	case t.Kind() == reflect.Pointer:
		return shape(t.Elem())
	case t.Kind() == reflect.Slice:
		return []any{shape(t.Elem())}
	case t.Kind() != reflect.Struct:
		return t.Kind()
	case t.PkgPath() == "github.com/wzshiming/bored/config":
		return t.Name()
	}
	fields := map[string]any{}
	for field := range t.Fields() {
		if field.Anonymous {
			maps.Copy(fields, shape(field.Type).(map[string]any))
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		fields[name] = shape(field.Type)
	}
	return fields
}

// TestTypesAreThoseOfTheAPI has the types of this package, which are written apart to need nothing of the runtime, tell
// all that the API does.
func TestTypesAreThoseOfTheAPI(t *testing.T) {
	for _, pair := range [][2]reflect.Type{
		{reflect.TypeFor[Status](), reflect.TypeFor[entry.Status]()},
		{reflect.TypeFor[Connection](), reflect.TypeFor[metrics.RuleConnection]()},
		{reflect.TypeFor[TraceRequest](), reflect.TypeFor[ways.TraceRequest]()},
		{reflect.TypeFor[Trace](), reflect.TypeFor[ways.RouteTrace]()},
		{reflect.TypeFor[List](), reflect.TypeFor[lists.Status]()},
		{reflect.TypeFor[LocateRequest](), reflect.TypeFor[geoip.LocateRequest]()},
		{reflect.TypeFor[Located](), reflect.TypeFor[geoip.Located]()},
		{reflect.TypeFor[GeoIP](), reflect.TypeFor[geoip.Databases]()},
		{reflect.TypeFor[Server](), reflect.TypeFor[servers.Listed]()},
	} {
		if got, want := shape(pair[0]), shape(pair[1]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s is %v, want %v as %s", pair[0], got, want, pair[1])
		}
	}
	for got, want := range map[string]geoip.Status{
		LocatedFound: geoip.StatusFound, LocatedPending: geoip.StatusPending, LocatedFailed: geoip.StatusFailed,
	} {
		if got != string(want) {
			t.Errorf("the status %q, want %q", got, want)
		}
	}
	for got, want := range map[string]geoip.State{
		GeoIPDisabled: geoip.StateDisabled, GeoIPIdle: geoip.StateIdle, GeoIPLoading: geoip.StateLoading,
		GeoIPReady: geoip.StateReady, GeoIPFailed: geoip.StateFailed,
	} {
		if got != string(want) {
			t.Errorf("the state %q, want %q", got, want)
		}
	}
	for got, want := range map[string]entry.Kind{
		KindProxy: entry.KindProxy, KindForward: entry.KindForward, KindTUN: entry.KindTUN, KindTPROXY: entry.KindTPROXY,
	} {
		if got != string(want) {
			t.Errorf("the kind %q, want %q", got, want)
		}
	}
}
