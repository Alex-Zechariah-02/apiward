// JSON media type acceptance: only application/json, optionally charset=utf-8.

package policy

import "testing"

func TestMediaTypes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		fields []string
		ok     bool
	}{
		{[]string{"application/json"}, true},
		{[]string{"Application/JSON"}, true},
		{[]string{"application/json; charset=utf-8"}, true},
		{[]string{"application/json;charset=UTF-8"}, true},
		{[]string{"application/json; charset=\"utf-8\""}, true},
		{nil, false},
		{[]string{""}, false},
		{[]string{"application/json", "application/json"}, false},
		{[]string{"application/json; charset=latin1"}, false},
		{[]string{"application/json; charset=utf-16"}, false},
		{[]string{"application/json; boundary=x"}, false},
		// mime.ParseMediaType accepts a parameter repeated with the same
		// value, which is unambiguous, and refuses conflicting repeats.
		{[]string{"application/json; charset=utf-8; charset=utf-8"}, true},
		{[]string{"application/json; charset=utf-8; charset=latin1"}, false},
		{[]string{"application/json; charset=latin1; charset=utf-8"}, false},
		{[]string{"application/json;;"}, false},
		{[]string{"application/json, text/plain"}, false},
		{[]string{"text/json"}, false},
		{[]string{"text/plain"}, false},
		{[]string{"application/x-www-form-urlencoded"}, false},
		{[]string{"application/json-patch+json"}, false},
		{[]string{"application/problem+json"}, false},
		{[]string{"multipart/form-data; boundary=x"}, false},
	}
	for _, tc := range cases {
		if got := IsJSONMedia(tc.fields); got != tc.ok {
			t.Errorf("%q: %v, want %v", tc.fields, got, tc.ok)
		}
	}
}
