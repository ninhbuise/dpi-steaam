package dns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLookupAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("name") != "store.steampowered.com" || r.Header.Get("Accept") != "application/dns-json" {
			http.Error(w, "bad query", 400)
			return
		}
		w.Write([]byte(`{"Status":0,"Answer":[
			{"type":5,"TTL":300,"data":"cname.example."},
			{"type":1,"TTL":120,"data":"23.1.2.3"},
			{"type":1,"TTL":60,"data":"23.1.2.4"}]}`))
	}))
	defer srv.Close()

	r := New([]string{srv.URL + "/dns-query"}, false)
	r.client = srv.Client()
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }

	ips, err := r.Lookup(context.Background(), "Store.SteamPowered.com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || ips[0].String() != "23.1.2.3" {
		t.Fatalf("ips = %v", ips)
	}

	r.Lookup(context.Background(), "store.steampowered.com")
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit, server hits = %d", hits.Load())
	}

	now = now.Add(61 * time.Second) // min TTL was 60s
	r.Lookup(context.Background(), "store.steampowered.com")
	if hits.Load() != 2 {
		t.Fatalf("expected refetch after TTL, hits = %d", hits.Load())
	}
}

func TestLookupFailover(t *testing.T) {
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Status":2}`)) // SERVFAIL
	}))
	defer bad.Close()
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"TTL":300,"data":"1.2.3.4"}]}`))
	}))
	defer good.Close()

	r := New([]string{bad.URL, good.URL}, false)
	// Both test servers share httptest's CA, so one client trusts both.
	r.client = good.Client()
	ips, err := r.Lookup(context.Background(), "steamcommunity.com")
	if err != nil || len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("ips = %v, err = %v", ips, err)
	}
}

func TestIPLiteral(t *testing.T) {
	r := New(nil, false)
	ips, err := r.Lookup(context.Background(), "10.0.0.1")
	if err != nil || ips[0].String() != "10.0.0.1" {
		t.Fatalf("ips = %v, err = %v", ips, err)
	}
}
