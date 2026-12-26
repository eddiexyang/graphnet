package underlay

import (
	"slices"
	"strings"
	"testing"
)

func TestParseFlags(t *testing.T) {
	for in, want := range map[string]uint32{"": 0, "51820": 51820, "0xca6c": 0xca6c, " 0x1 ": 1, "4294967295": 0xffffffff} {
		if got, err := ParseFWMark(in); err != nil || got != want {
			t.Errorf("ParseFWMark(%q) = %#x, %v; want %#x", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "0x0", "-1", "4294967296", "mark", "0x"} {
		if _, err := ParseFWMark(in); err == nil {
			t.Errorf("ParseFWMark(%q) accepted", in)
		}
	}
	for _, in := range []string{"", "auto", "en0", "Ethernet 2", "Wi-Fi"} {
		if got, err := ParseBindInterface(in); err != nil || got != in {
			t.Errorf("ParseBindInterface(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"en0\n", "a%b", `a"b`, strings.Repeat("x", 257)} {
		if _, err := ParseBindInterface(in); err == nil {
			t.Errorf("ParseBindInterface(%q) accepted", in)
		}
	}
}

// Each flag is for its platforms, and an installed service gets back the
// flags of the options.
func TestOptionsByPlatform(t *testing.T) {
	mark, bind := Options{FWMark: 0xca6c}, Options{BindInterface: Auto}
	for _, tc := range []struct {
		options Options
		goos    string
		ok      bool
	}{
		{mark, "linux", true}, {mark, "darwin", false}, {mark, "windows", false},
		{bind, "darwin", true}, {bind, "windows", true}, {bind, "linux", false}, {bind, "freebsd", false},
		{Options{}, "freebsd", true},
	} {
		if err := tc.options.Validate(tc.goos); (err == nil) != tc.ok {
			t.Errorf("%+v on %s: %v", tc.options, tc.goos, err)
		}
	}
	if got := mark.Args(); !slices.Equal(got, []string{"--fwmark", "0xca6c"}) {
		t.Errorf("args %v", got)
	}
	if got := (Options{BindInterface: "Ethernet 2"}).Args(); !slices.Equal(got, []string{"--bind-interface", "Ethernet 2"}) {
		t.Errorf("args %v", got)
	}
	if got := (Options{}).Args(); len(got) != 0 {
		t.Errorf("args %v", got)
	}
}

// Auto takes, per family, the default route that is not a GraphNet
// interface: an unscoped one before a scoped one, then the lowest metric.
func TestChooseInterfaces(t *testing.T) {
	owned := func(index int) bool { return index == 9 }
	for _, tc := range []struct {
		name   string
		routes []defaultRoute
		v4, v6 int
	}{
		{"none", nil, 0, 0},
		{"the host's default route", []defaultRoute{{Family: 4, Index: 4}, {Family: 6, Index: 4}}, 4, 4},
		{"default into the GraphNet interface", []defaultRoute{{Family: 4, Index: 9}, {Family: 4, Index: 4, Scoped: true}}, 4, 0},
		{"unscoped before scoped", []defaultRoute{{Family: 4, Index: 5, Scoped: true}, {Family: 4, Index: 4}}, 4, 0},
		{"lowest metric", []defaultRoute{{Family: 4, Index: 5, Metric: 50}, {Family: 4, Index: 4, Metric: 25}, {Family: 6, Index: 7, Metric: 10}, {Family: 6, Index: 8, Metric: 10}}, 4, 7},
		{"only GraphNet", []defaultRoute{{Family: 4, Index: 9}, {Family: 6, Index: 9}}, 0, 0},
	} {
		if v4, v6 := chooseInterfaces(tc.routes, owned); v4 != tc.v4 || v6 != tc.v6 {
			t.Errorf("%s: %d, %d; want %d, %d", tc.name, v4, v6, tc.v4, tc.v6)
		}
	}
}
