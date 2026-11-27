package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"dpi/internal/config"
	"dpi/internal/evasion"
)

// ServeHTTP accepts HTTP proxy clients (CONNECT and plain HTTP) on ln.
func (s *Server) ServeHTTP(ln net.Listener) error { return serve(ln, s.handleHTTP) }

func (s *Server) handleHTTP(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		host, port, err := splitHostPort(req.Host, 443)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		s.tunnel(c, br, host, port)
		return
	}

	if req.URL.Host == "" {
		// A browser pointed directly at the proxy port.
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\ndpi proxy is running\n")
		return
	}
	s.forwardHTTP(c, req)
}

// forwardHTTP relays one plain-HTTP request (Connection: close) using the
// first strategy for the host. For split strategies the Host header is cut
// across TCP segments.
func (s *Server) forwardHTTP(c net.Conn, req *http.Request) {
	host, port, err := splitHostPort(req.URL.Host, 80)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	st := s.rt.Chain(host)[0]

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	uc, err := s.dial(ctx, host, port, st)
	cancel()
	if err != nil {
		s.log.Info("http dial failed", "host", host, "strategy", st, "err", err)
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer uc.Close()

	var w net.Conn = uc
	if st == config.Split || st == config.TLSRec {
		w = evasion.NewConn(uc, st, s.opts)
	}

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	req.RequestURI = ""
	if err := req.Write(w); err != nil {
		s.log.Info("http write failed", "host", host, "err", err)
		return
	}
	s.log.Debug("http", "host", host, "strategy", st)
	io.Copy(c, uc)
}
