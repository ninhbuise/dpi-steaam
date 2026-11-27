package evasion

import (
	"bytes"
	"math/rand"
	"net"
	"time"

	"dpi/internal/config"
)

// Options tunes how data is fragmented.
type Options struct {
	Delay     time.Duration
	FirstByte bool
	MixCase   bool
}

// OptionsFrom builds Options from the config.
func OptionsFrom(c *config.Config) Options {
	return Options{Delay: c.Delay(), FirstByte: c.Split.FirstByte, MixCase: c.Split.MixCase}
}

// Apply returns the bytes to send for strategy s and the offsets at which
// to cut them into separate TCP segments. For Direct and Upstream (or data
// that is neither a ClientHello nor an HTTP request) data is returned as is.
func Apply(data []byte, s config.Strategy, o Options) (out []byte, cuts []int) {
	if s != config.Split && s != config.TLSRec {
		return data, nil
	}

	h, err := ParseClientHello(data)
	if err != nil {
		// Plain HTTP: cut inside the Host header value.
		if mid := httpHostMid(data); mid > 0 {
			if o.FirstByte {
				return data, []int{1, mid}
			}
			return data, []int{mid}
		}
		return data, nil
	}

	out = data
	mid := 1
	if h.SNILen > 0 {
		mid = h.SNIOffset + h.SNILen/2
		if o.MixCase {
			out = bytes.Clone(data)
			mixCase(out[h.SNIOffset : h.SNIOffset+h.SNILen])
		}
	}

	if s == config.TLSRec {
		if rec, ok := splitRecord(out, mid); ok {
			out = rec
		}
	}
	if o.FirstByte && mid > 1 {
		return out, []int{1, mid}
	}
	return out, []int{mid}
}

// splitRecord turns the single TLS record at the start of b into two
// records, the first ending at absolute offset at.
func splitRecord(b []byte, at int) ([]byte, bool) {
	n := RecordLen(b)
	if n < 0 || n > len(b) || at <= 5 || at >= n {
		return b, false
	}
	payload := b[5:n]
	first := at - 5
	second := len(payload) - first

	out := make([]byte, 0, len(b)+5)
	out = append(out, 0x16, b[1], b[2], byte(first>>8), byte(first))
	out = append(out, payload[:first]...)
	out = append(out, 0x16, b[1], b[2], byte(second>>8), byte(second))
	out = append(out, payload[first:]...)
	out = append(out, b[n:]...)
	return out, true
}

// httpHostMid returns the offset of the middle of the Host header value in
// an HTTP request, or -1.
func httpHostMid(b []byte) int {
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		end = len(b)
	}
	lower := bytes.ToLower(b[:end])
	i := bytes.Index(lower, []byte("\r\nhost:"))
	if i < 0 {
		return -1
	}
	start := i + len("\r\nhost:")
	for start < end && b[start] == ' ' {
		start++
	}
	stop := bytes.Index(b[start:end], []byte("\r\n"))
	if stop < 0 {
		stop = end - start
	}
	if stop < 2 {
		return -1
	}
	return start + stop/2
}

func mixCase(b []byte) {
	for i, c := range b {
		if c >= 'a' && c <= 'z' && rand.Intn(2) == 0 {
			b[i] = c - 'a' + 'A'
		}
	}
}

// WriteSegments writes data to conn, issuing a separate Write (and so a
// separate TCP segment, since Go enables TCP_NODELAY) at each cut.
func WriteSegments(conn net.Conn, data []byte, cuts []int, delay time.Duration) error {
	prev := 0
	for _, c := range cuts {
		if c <= prev || c >= len(data) {
			continue
		}
		if _, err := conn.Write(data[prev:c]); err != nil {
			return err
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		prev = c
	}
	_, err := conn.Write(data[prev:])
	return err
}

// Send applies strategy s to data and writes it to conn.
func Send(conn net.Conn, data []byte, s config.Strategy, o Options) error {
	out, cuts := Apply(data, s, o)
	return WriteSegments(conn, out, cuts, o.Delay)
}

// Conn wraps a net.Conn and applies a strategy to the first Write only.
// Useful for wrapping a conn handed to crypto/tls, which writes the whole
// ClientHello in one call.
type Conn struct {
	net.Conn
	strategy config.Strategy
	opts     Options
	done     bool
}

// NewConn wraps c.
func NewConn(c net.Conn, s config.Strategy, o Options) *Conn {
	return &Conn{Conn: c, strategy: s, opts: o}
}

func (c *Conn) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	if err := Send(c.Conn, b, c.strategy, c.opts); err != nil {
		return 0, err
	}
	return len(b), nil
}
