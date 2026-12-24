package capture

import (
	"errors"
	"fmt"
	"testing"
)

func TestRetries(test *testing.T) {
	for _, scenario := range []struct {
		err  error
		want bool
	}{
		{errors.New("tt open failed"), true},
		{fmt.Errorf("tt: %w", ErrDenied), false},
		{errors.ErrUnsupported, false},
	} {
		if got := Retries(scenario.err); got != scenario.want {
			test.Errorf("Retries(%v) = %v, want %v", scenario.err, got, scenario.want)
		}
	}
}
