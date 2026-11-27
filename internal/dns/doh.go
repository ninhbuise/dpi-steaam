// Package dns resolves hostnames over DNS-over-HTTPS (JSON API) so that
// poisoned answers from the ISP resolver are ignored.
package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	minTTL = 30 * time.Second
	maxTTL = time.Hour
)

// Resolver is a caching DoH resolver. It returns IPv4 addresses only.
type Resolver struct {
	urls           []string
	systemFallback bool
	client         *http.Client
	now            func() time.Time

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	ips []net.IP
	exp time.Time
}

// New creates a resolver querying urls in order. DoH servers should be
// given by IP (https://1.1.1.1/dns-query) so they need no DNS themselves.
func New(urls []string, systemFallback bool) *Resolver {
	tr := &http.Transport{
		Proxy:               nil, // never route DoH through ourselves
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	return &Resolver{
		urls:           urls,
		systemFallback: systemFallback,
		client:         &http.Client{Transport: tr, Timeout: 6 * time.Second},
		now:            time.Now,
		cache:          map[string]entry{},
	}
}

// Lookup returns the IPv4 addresses for host. IP literals are returned as is.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	r.mu.Lock()
	if e, ok := r.cache[host]; ok && r.now().Before(e.exp) {
		r.mu.Unlock()
		return e.ips, nil
	}
	r.mu.Unlock()

	var lastErr error
	for _, u := range r.urls {
		ips, ttl, err := r.query(ctx, u, host)
		if err == nil && len(ips) == 0 {
			err = errors.New("no A records")
		}
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", u, err)
			continue
		}
		r.mu.Lock()
		r.cache[host] = entry{ips: ips, exp: r.now().Add(ttl)}
		r.mu.Unlock()
		return ips, nil
	}

	if r.systemFallback {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = errors.Join(lastErr, fmt.Errorf("system dns: %w", err))
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no resolvers configured")
	}
	return nil, fmt.Errorf("resolve %s: %w", host, lastErr)
}

// LookupDoH is like Lookup but never falls back to the system resolver.
// Used by the probe to compare answers.
func (r *Resolver) LookupDoH(ctx context.Context, host string) ([]net.IP, error) {
	var lastErr error = errors.New("no doh servers configured")
	for _, u := range r.urls {
		ips, _, err := r.query(ctx, u, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err == nil {
			err = errors.New("no A records")
		}
		lastErr = err
	}
	return nil, lastErr
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func (r *Resolver) query(ctx context.Context, base, host string) ([]net.IP, time.Duration, error) {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	q := url.Values{"name": {host}, "type": {"A"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+sep+q.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("http %d", resp.StatusCode)
	}
	var dr dohResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&dr); err != nil {
		return nil, 0, fmt.Errorf("decode: %w", err)
	}
	if dr.Status != 0 {
		return nil, 0, fmt.Errorf("rcode %d", dr.Status)
	}

	ttl := maxTTL
	var ips []net.IP
	for _, a := range dr.Answer {
		if a.Type != 1 { // A
			continue
		}
		ip := net.ParseIP(a.Data).To4()
		if ip == nil {
			continue
		}
		ips = append(ips, ip)
		if t := time.Duration(a.TTL) * time.Second; t < ttl {
			ttl = t
		}
	}
	if ttl < minTTL {
		ttl = minTTL
	}
	return ips, ttl, nil
}
