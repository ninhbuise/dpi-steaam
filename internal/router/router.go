// Package router decides which strategies to try for a host, in order, and
// remembers which one worked.
package router

import (
	"strings"
	"sync"

	"dpi/internal/config"
)

// Router picks strategies per host.
type Router struct {
	cfg     *config.Config
	learned sync.Map // host -> config.Strategy
}

// New creates a router.
func New(cfg *config.Config) *Router { return &Router{cfg: cfg} }

// Chain returns the strategies to try for host, best guess first. Without
// auto_fallback only one strategy is returned.
func (r *Router) Chain(host string) []config.Strategy {
	host = strings.ToLower(host)
	first := r.cfg.DefaultStrategy
	if rule := r.cfg.RuleFor(host); rule != nil {
		first = rule.Strategy
	}
	if v, ok := r.learned.Load(host); ok {
		first = v.(config.Strategy)
	}
	if !r.cfg.AutoFallback {
		return []config.Strategy{first}
	}

	order := []config.Strategy{config.Direct, config.Split, config.TLSRec}
	if r.cfg.Upstream != "" {
		order = append(order, config.Upstream)
	}
	chain := []config.Strategy{first}
	for _, s := range order {
		if s != first {
			chain = append(chain, s)
		}
	}
	return chain
}

// Learn records that s worked for host.
func (r *Router) Learn(host string, s config.Strategy) {
	r.learned.Store(strings.ToLower(host), s)
}
