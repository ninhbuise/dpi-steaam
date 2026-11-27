// Package config loads dpi's JSON configuration and provides defaults
// tuned for reaching Steam through DNS poisoning and SNI-based DPI.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Strategy is how a connection to a destination is made.
type Strategy string

const (
	// Direct connects normally (DNS still goes through DoH).
	Direct Strategy = "direct"
	// Split sends the TLS ClientHello in several TCP segments, cut inside the SNI.
	Split Strategy = "split"
	// TLSRec splits the ClientHello into two TLS records (and TCP segments),
	// which also defeats DPI boxes that reassemble TCP streams.
	TLSRec Strategy = "tlsrec"
	// Upstream relays the connection through the configured SOCKS5 upstream.
	Upstream Strategy = "upstream"
)

// Valid reports whether s is a known strategy.
func (s Strategy) Valid() bool {
	switch s {
	case Direct, Split, TLSRec, Upstream:
		return true
	}
	return false
}

// Rule assigns a strategy to a set of domains (suffix match).
type Rule struct {
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	Strategy Strategy `json:"strategy"`
}

// SplitOptions tunes the split / tlsrec strategies.
type SplitOptions struct {
	// DelayMs is the pause between TCP segments. A few ms helps against DPI
	// that merges segments arriving back-to-back.
	DelayMs int `json:"delay_ms"`
	// FirstByte additionally cuts after the very first byte of the hello.
	FirstByte bool `json:"first_byte"`
	// MixCase randomises the case of the SNI hostname (sTeAmPoWeReD.com).
	MixCase bool `json:"sni_mixcase"`
}

// Config is the whole configuration file.
type Config struct {
	HTTPListen        string       `json:"http_listen"`
	SOCKSListen       string       `json:"socks_listen"`
	DoH               []string     `json:"doh"`
	SystemDNSFallback bool         `json:"system_dns_fallback"`
	Upstream          string       `json:"upstream"`
	DefaultStrategy   Strategy     `json:"default_strategy"`
	AutoFallback      bool         `json:"auto_fallback"`
	Split             SplitOptions `json:"split"`
	Rules             []Rule       `json:"rules"`
}

// SteamDomains are the domains the Steam client, store and community use.
var SteamDomains = []string{
	"steampowered.com",
	"steamcommunity.com",
	"steamstatic.com",
	"steamcontent.com",
	"steamserver.net",
	"steamusercontent.com",
	"steamgames.com",
	"steam-chat.com",
	"steamchina.com",
	"valvesoftware.com",
	"steamcdn-a.akamaihd.net",
	"steamuserimages-a.akamaihd.net",
	"steamcommunity-a.akamaihd.net",
	"steamstore-a.akamaihd.net",
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		HTTPListen:  "127.0.0.1:8881",
		SOCKSListen: "127.0.0.1:8882",
		DoH: []string{
			"https://1.1.1.1/dns-query",
			"https://8.8.8.8/resolve",
		},
		SystemDNSFallback: true,
		DefaultStrategy:   Direct,
		AutoFallback:      true,
		Split:             SplitOptions{DelayMs: 5, FirstByte: true},
		Rules: []Rule{{
			Name:     "steam",
			Domains:  append([]string(nil), SteamDomains...),
			Strategy: Split,
		}},
	}
}

// Load reads path on top of the defaults. A missing file is not an error:
// the defaults are returned and found is false.
func Load(path string) (cfg *Config, found bool, err error) {
	cfg = Default()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, true, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, true, nil
}

// Validate checks the configuration for mistakes.
func (c *Config) Validate() error {
	if c.HTTPListen == "" && c.SOCKSListen == "" {
		return errors.New("http_listen and socks_listen are both empty")
	}
	if !c.DefaultStrategy.Valid() {
		return fmt.Errorf("default_strategy %q is not one of direct, split, tlsrec, upstream", c.DefaultStrategy)
	}
	if c.DefaultStrategy == Upstream && c.Upstream == "" {
		return errors.New("default_strategy is upstream but upstream is empty")
	}
	for i, r := range c.Rules {
		if !r.Strategy.Valid() {
			return fmt.Errorf("rules[%d] (%s): strategy %q is not valid", i, r.Name, r.Strategy)
		}
		if r.Strategy == Upstream && c.Upstream == "" {
			return fmt.Errorf("rules[%d] (%s) uses upstream but upstream is empty", i, r.Name)
		}
	}
	if len(c.DoH) == 0 && !c.SystemDNSFallback {
		return errors.New("no doh servers and system_dns_fallback is false: nothing can be resolved")
	}
	return nil
}

// Delay returns the split delay as a duration.
func (c *Config) Delay() time.Duration {
	return time.Duration(c.Split.DelayMs) * time.Millisecond
}

// Match reports whether host equals domain or is a subdomain of it.
func Match(host, domain string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	domain = strings.ToLower(strings.TrimPrefix(domain, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// RuleFor returns the first rule matching host, or nil.
func (c *Config) RuleFor(host string) *Rule {
	for i := range c.Rules {
		for _, d := range c.Rules[i].Domains {
			if Match(host, d) {
				return &c.Rules[i]
			}
		}
	}
	return nil
}
