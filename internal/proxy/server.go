// Package proxy implements the local HTTP and SOCKS5 front-ends and the
// tunnel that tries evasion strategies until one gets a server reply.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"time"

	"dpi/internal/config"
	"dpi/internal/dns"
	"dpi/internal/evasion"
	"dpi/internal/router"
	"dpi/internal/upstream"
)

const (
	firstReadTimeout = 1 * time.Second  // wait for the client's first bytes (ClientHello)
	helloRestTimeout = 2 * time.Second  // wait for the rest of a fragmented ClientHello
	replyTimeout     = 6 * time.Second  // wait for the server's first reply
	dialTimeout      = 5 * time.Second  // per IP
	halfCloseLinger  = 30 * time.Second // after one direction ends
)

// Server holds what the front-ends share.
type Server struct {
	cfg  *config.Config
	res  *dns.Resolver
	rt   *router.Router
	opts evasion.Options
	log  *slog.Logger
}

// New creates a server.
func New(cfg *config.Config, res *dns.Resolver, rt *router.Router, opts evasion.Options, log *slog.Logger) *Server {
	return &Server{cfg: cfg, res: res, rt: rt, opts: opts, log: log}
}

func serve(ln net.Listener, handle func(net.Conn)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go handle(c)
	}
}

// dial connects to host:port using strategy s's transport (upstream or
// direct via DoH-resolved IPs). It does not send anything.
func (s *Server) dial(ctx context.Context, host string, port int, st config.Strategy) (net.Conn, error) {
	if st == config.Upstream {
		return upstream.Dial(ctx, s.cfg.Upstream, host, port)
	}
	ips, err := s.res.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) > 3 {
		ips = ips[:3]
	}
	d := net.Dialer{Timeout: dialTimeout}
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// readFirst reads the client's first payload. For TLS it keeps reading
// until the whole first record (the ClientHello) has arrived. It returns
// nil if the client sends nothing quickly (server-speaks-first protocols).
func readFirst(c net.Conn, br *bufio.Reader) []byte {
	defer c.SetReadDeadline(time.Time{})
	c.SetReadDeadline(time.Now().Add(firstReadTimeout))
	tmp := make([]byte, 16*1024+5)
	n, _ := br.Read(tmp)
	if n == 0 {
		return nil
	}
	buf := append([]byte(nil), tmp[:n]...)
	want := evasion.RecordLen(buf)
	for want > 0 && len(buf) < want {
		c.SetReadDeadline(time.Now().Add(helloRestTimeout))
		n, err := br.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf
}

// tunnel connects the client to host:port, trying each strategy in the
// router's chain until the server answers the ClientHello, then relays.
// The client conn must already have been told the tunnel is open.
func (s *Server) tunnel(c net.Conn, br *bufio.Reader, host string, port int) {
	first := readFirst(c, br)
	isTLS := evasion.RecordLen(first) > 0

	chain := s.rt.Chain(host)
	if !isTLS {
		// Without a TLS handshake there is no reliable "it worked" signal.
		chain = chain[:1]
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	skipLocal := false
	for _, st := range chain {
		if skipLocal && st != config.Upstream {
			continue
		}
		uc, err := s.dial(ctx, host, port, st)
		if err != nil {
			s.log.Info("dial failed", "host", host, "port", port, "strategy", st, "err", err)
			if st != config.Upstream {
				// Same IPs for every local strategy; only upstream can help.
				skipLocal = true
			}
			continue
		}

		if len(first) > 0 {
			if err := evasion.Send(uc, first, st, s.opts); err != nil {
				s.log.Info("send failed", "host", host, "strategy", st, "err", err)
				uc.Close()
				continue
			}
		}

		var reply []byte
		if isTLS {
			uc.SetReadDeadline(time.Now().Add(replyTimeout))
			buf := make([]byte, 32*1024)
			n, err := uc.Read(buf)
			uc.SetReadDeadline(time.Time{})
			if n == 0 {
				s.log.Info("strategy failed", "host", host, "strategy", st, "err", describe(err))
				uc.Close()
				continue
			}
			reply = buf[:n]
			s.rt.Learn(host, st)
		}

		s.log.Debug("connected", "host", host, "port", port, "strategy", st)
		if len(reply) > 0 {
			if _, err := c.Write(reply); err != nil {
				uc.Close()
				return
			}
		}
		pipe(c, br, uc)
		return
	}
	s.log.Warn("all strategies failed", "host", host, "port", port, "tried", chain)
}

func describe(err error) string {
	if err == nil {
		return "no data"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout (packets dropped?)"
	}
	if errors.Is(err, io.EOF) {
		return "closed by peer (EOF)"
	}
	return err.Error()
}

type closeWriter interface{ CloseWrite() error }

// pipe relays both directions until both end (or one ends and the other
// lingers too long), then closes the upstream conn.
func pipe(c net.Conn, br *bufio.Reader, uc net.Conn) {
	defer uc.Close()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(uc, br)
		if cw, ok := uc.(closeWriter); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, uc)
		if cw, ok := c.(closeWriter); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(halfCloseLinger):
	}
	c.Close()
}

func splitHostPort(hostport string, defPort int) (string, int, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		// No port given.
		return hostport, defPort, nil
	}
	p, err := strconv.Atoi(ps)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("bad port in %q", hostport)
	}
	return host, p, nil
}
