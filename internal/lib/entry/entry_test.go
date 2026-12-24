package entry

import (
	"errors"
	"slices"
	"testing"
)

func TestDisplayAddress(t *testing.T) {
	for want, rule := range map[string]Rule{
		"127.0.0.1:1097": {Address: "0.0.0.0:1097"},
		"0.0.0.0:1099":   {Address: "0.0.0.0:1099", Remote: true},
		"192.0.2.1:80":   {Address: "192.0.2.1:80"},
		"":               {Kind: KindTUN},
	} {
		if address := rule.DisplayAddress(); address != want {
			t.Errorf("address of %+v = %q, want %q", rule, address, want)
		}
	}
}

func TestStatusOf(t *testing.T) {
	status := StatusOf([]Rule{
		{Name: "beta", Kind: KindForward, Address: "0.0.0.0:1099", Target: "192.0.2.1:80", Remote: true, Running: true},
		{Name: "tproxy", Kind: KindTPROXY, Running: true, TProxy: "nftables"},
		{Name: "tun", Kind: KindTUN, Attempt: 2, Err: errors.New("no device")},
	})
	want := []RuleStatus{
		{Name: "beta", Kind: KindForward, Address: "0.0.0.0:1099", Target: "192.0.2.1:80", Remote: true, Running: true},
		{Name: "tproxy", Kind: KindTPROXY, Running: true, TProxy: "nftables"},
		{Name: "tun", Kind: KindTUN, Attempt: 2, Error: "no device"},
	}
	if !slices.Equal(status.Rules, want) {
		t.Fatalf("status = %+v, want %+v", status.Rules, want)
	}
	if empty := StatusOf(nil); empty.Rules == nil {
		t.Error("the status of no entry has no list, want an empty one")
	}
}
