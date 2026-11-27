package router

import (
	"reflect"
	"testing"

	"dpi/internal/config"
)

func TestChain(t *testing.T) {
	cfg := config.Default()
	r := New(cfg)

	got := r.Chain("store.steampowered.com")
	want := []config.Strategy{config.Split, config.Direct, config.TLSRec}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("steam chain = %v, want %v", got, want)
	}

	if got := r.Chain("example.com")[0]; got != config.Direct {
		t.Fatalf("default first = %v", got)
	}

	r.Learn("store.steampowered.com", config.TLSRec)
	if got := r.Chain("STORE.steampowered.com")[0]; got != config.TLSRec {
		t.Fatalf("learned first = %v", got)
	}

	cfg.Upstream = "127.0.0.1:40000"
	if c := r.Chain("example.com"); c[len(c)-1] != config.Upstream {
		t.Fatalf("upstream should be last: %v", c)
	}

	cfg.AutoFallback = false
	if c := r.Chain("example.com"); len(c) != 1 {
		t.Fatalf("no fallback chain = %v", c)
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		host, dom string
		want      bool
	}{
		{"steampowered.com", "steampowered.com", true},
		{"store.steampowered.com.", "steampowered.com", true},
		{"notsteampowered.com", "steampowered.com", false},
		{"steampowered.com.evil", "steampowered.com", false},
	}
	for _, c := range cases {
		if got := config.Match(c.host, c.dom); got != c.want {
			t.Errorf("Match(%q,%q) = %v", c.host, c.dom, got)
		}
	}
}
