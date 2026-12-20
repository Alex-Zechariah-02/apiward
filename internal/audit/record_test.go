// The record encoder writes exactly what encoding/json writes for the same
// event, so the log's bytes did not change with it, and leaves out no field
// of Event, whichever field a later change adds.

package audit

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRecordMatchesEncodingJSON(t *testing.T) {
	at := time.Date(2026, 11, 19, 8, 22, 33, 123456789, time.UTC)
	var all stages
	for i := range all {
		all[i] = StageReject
	}
	odd := "q\"b\\s<a>&\n\t\x01 é " + string(rune(0x2028)) + string(rune(0x2029)) + string([]byte{0xff, 'x'})
	events := []Event{
		{},
		{Schema: EventSchema, ID: "boot-1", Time: at, Seq: 1, Kind: "request.admitted", RequestID: "r1", Stage: "AUDIT",
			Stages: stages{StagePass}, Modules: map[string]string{"b": "PASS", "a": "NE"}, Decision: "admit", Status: http.StatusCreated,
			Method: "POST", Path: "/orders/" + odd, Truncated: true, ForwardedPath: "/x", Operation: "op", API: "api",
			Subject: odd, Roles: []string{"A", odd}, IgnoredRoles: []string{"Z"}, ClientAddress: "192.0.2.1",
			DurationMS: 1.25, UpstreamMS: 0.0000001, Actor: "admin", Session: "s", Generation: "g", Profile: "core"},
		{Kind: "audit.evicted", Stages: all, Upstream: "u", UpstreamAddress: "a:1", ResolvedDigest: "d", Transition: "t",
			Revision: -1, Candidate: 2, Provisional: 3, RollbackTarget: 4, Deadline: at, Override: 5, Target: "x", Expires: at,
			Reason: "r", Lost: 9, File: "f", Offset: 10, Bytes: 11, Digest: "h", First: at, Last: at.Add(time.Hour),
			Counts: map[string]uint64{"z": 1, "a": 2}, Signature: "sig", Addresses: []AddressCount{{"192.0.2.1", 3}, {odd, 4}},
			OldHighWater: at.Add(time.Hour), NewHighWater: at, Ended: []string{"t1", odd},
			DurationMS: 1e21, Status: -3},
		{DurationMS: 123456.789, UpstreamMS: 3e-9},
	}
	for i, e := range events {
		want, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(appendRecord(nil, &e)); got != string(want) {
			t.Errorf("event %d:\n got %s\nwant %s", i, got, want)
		}
	}
	if strings.Contains(string(appendRecord(nil, &events[1])), "<a>") {
		t.Error("HTML characters are written unescaped")
	}
}

// TestRecordEncodesEveryField sets every field of Event, so a field the
// encoder leaves out fails here even when no event above sets it.
func TestRecordEncodesEveryField(t *testing.T) {
	var e Event
	fill(t, reflect.ValueOf(&e).Elem(), time.Date(2026, 11, 19, 8, 22, 33, 0, time.UTC))
	value := reflect.ValueOf(e)
	for i := range value.NumField() {
		if value.Type().Field(i).IsExported() && value.Field(i).IsZero() {
			t.Fatalf("field %s left unset", value.Type().Field(i).Name)
		}
	}
	want, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(appendRecord(nil, &e)); got != string(want) {
		t.Errorf("every field set:\n got %s\nwant %s", got, want)
	}
}

// fill gives every field of v a value other than its zero, by kind; a kind
// it does not know fails the test, so a new kind of field is filled here too.
func fill(t *testing.T, v reflect.Value, at time.Time) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("s")
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint64:
		v.SetUint(8)
	case reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(at))
			return
		}
		// Unexported fields are not part of the record encoding/json writes.
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(t, v.Field(i), at)
			}
		}
	case reflect.Array:
		for i := range v.Len() {
			fill(t, v.Index(i), at)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0), at)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key, element := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(t, key, at)
		fill(t, element, at)
		v.SetMapIndex(key, element)
	case reflect.Invalid, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32,
		reflect.Uintptr, reflect.Float32, reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func, reflect.Interface,
		reflect.Pointer, reflect.UnsafePointer:
		t.Fatalf("no value for a field of kind %s", v.Kind())
	}
}

// TestStagesUnmarshalRoundTrip decodes a record back into an Event: stage
// results and override IDs survive, and a record with no stages key or a
// stages null decodes to no stage results.
func TestStagesUnmarshalRoundTrip(t *testing.T) {
	t.Parallel()
	var in Event
	in.Stages[StageRoute] = StagePass
	in.Stages[StageJWT] = StageReject
	in.Overrides = []int64{7, 42}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Event
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	want := in.Stages
	for i, s := range want {
		if s == "" {
			want[i] = StageNotRun
		}
	}
	if out.Stages != want {
		t.Errorf("stages: got %v, want %v", out.Stages, want)
	}
	if !slices.Equal(out.Overrides, in.Overrides) {
		t.Errorf("overrides: got %v, want %v", out.Overrides, in.Overrides)
	}
	var bare Event
	if err := json.Unmarshal([]byte(`{"kind":"request.admitted"}`), &bare); err != nil {
		t.Fatal(err)
	}
	if bare.Stages != (stages{}) {
		t.Errorf("no stages key: got %v, want none", bare.Stages)
	}
	nulled := Event{Stages: in.Stages}
	if err := json.Unmarshal([]byte(`{"stages":null}`), &nulled); err != nil {
		t.Fatal(err)
	}
	if nulled.Stages != (stages{}) {
		t.Errorf("stages null: got %v, want none", nulled.Stages)
	}
}
