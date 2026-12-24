// Package checktest has what the tests of the sections of the configuration share: tables of the errors their checks
// return, and of the text their values are written as.
package checktest

import (
	"encoding/json"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

// Case is a value and the error its check returns for it, none when WantError is empty.
type Case[T any] struct {
	Name      string
	Value     T
	WantError string
}

// Run runs check on each case as a subtest.
func Run[T any](t *testing.T, check func(T) error, cases []Case[T]) {
	t.Helper()
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			err := check(test.Value)
			if test.WantError == "" {
				if err != nil {
					t.Fatalf("the check of %+v = %v, want nil", test.Value, err)
				}
			} else if err == nil || err.Error() != test.WantError {
				t.Fatalf("the check of %+v = %v, want %q", test.Value, err, test.WantError)
			}
		})
	}
}

// Text checks that value is written as wantYAML and wantJSON, and read back from both.
func Text[T any](t *testing.T, value T, wantYAML, wantJSON string) {
	t.Helper()
	out, err := yaml.Marshal(value)
	if err != nil || string(out) != wantYAML {
		t.Fatalf("yaml = %q, %v, want %q", out, err, wantYAML)
	}
	var fromYAML, fromJSON T
	if err := yaml.Unmarshal(out, &fromYAML); err != nil || !reflect.DeepEqual(fromYAML, value) {
		t.Fatalf("yaml round trip = %#v, %v, want %#v", fromYAML, err, value)
	}
	data, err := json.Marshal(value)
	if err != nil || string(data) != wantJSON {
		t.Fatalf("json = %s, %v, want %s", data, err, wantJSON)
	}
	if err := json.Unmarshal(data, &fromJSON); err != nil || !reflect.DeepEqual(fromJSON, value) {
		t.Fatalf("json round trip = %#v, %v, want %#v", fromJSON, err, value)
	}
}
