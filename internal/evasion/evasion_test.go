package evasion

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"dpi/internal/config"
)

// realHello captures a ClientHello produced by crypto/tls for sni.
func realHello(t *testing.T, sni string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: sni})
		tc.Handshake() // fails once c2 closes; we only need the hello
	}()
	c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64*1024)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	hello := buf[:n]
	for want := RecordLen(hello); len(hello) < want; {
		m, err := c2.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}
		n += m
		hello = buf[:n]
	}
	c2.Close()
	return append([]byte(nil), hello...)
}

func TestParseClientHello(t *testing.T) {
	const sni = "store.steampowered.com"
	b := realHello(t, sni)
	h, err := ParseClientHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.SNI != sni {
		t.Fatalf("SNI = %q, want %q", h.SNI, sni)
	}
	if got := string(b[h.SNIOffset : h.SNIOffset+h.SNILen]); got != sni {
		t.Fatalf("bytes at offset = %q", got)
	}
}

func TestParseNotHello(t *testing.T) {
	if _, err := ParseClientHello([]byte("GET / HTTP/1.1\r\n\r\n")); err != ErrNotClientHello {
		t.Fatalf("err = %v", err)
	}
	if _, err := ParseClientHello([]byte{0x16, 0x03}); err != ErrNotClientHello {
		t.Fatalf("short: err = %v", err)
	}
}

func TestSplitCutsInsideSNI(t *testing.T) {
	b := realHello(t, "steamcommunity.com")
	h, _ := ParseClientHello(b)
	out, cuts := Apply(b, config.Split, Options{FirstByte: true})
	if !bytes.Equal(out, b) {
		t.Fatal("split must not change bytes")
	}
	if len(cuts) != 2 || cuts[0] != 1 {
		t.Fatalf("cuts = %v", cuts)
	}
	if c := cuts[1]; c <= h.SNIOffset || c >= h.SNIOffset+h.SNILen {
		t.Fatalf("cut %d not inside SNI [%d,%d)", c, h.SNIOffset, h.SNIOffset+h.SNILen)
	}
}

// records parses consecutive TLS records and returns their payloads joined.
func records(t *testing.T, b []byte) (payload []byte, count int) {
	t.Helper()
	for len(b) > 0 {
		n := RecordLen(b)
		if n < 0 || n > len(b) {
			t.Fatalf("bad record at remaining len %d", len(b))
		}
		payload = append(payload, b[5:n]...)
		b = b[n:]
		count++
	}
	return payload, count
}

func TestTLSRecordSplit(t *testing.T) {
	b := realHello(t, "api.steampowered.com")
	out, cuts := Apply(b, config.TLSRec, Options{})
	got, n := records(t, out)
	want, _ := records(t, b)
	if n != 2 {
		t.Fatalf("records = %d, want 2", n)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("reassembled payload differs from original")
	}
	if len(cuts) != 1 || RecordLen(out) != cuts[0] {
		t.Fatalf("TCP cut %v should be at first record end %d", cuts, RecordLen(out))
	}
}

func TestMixCase(t *testing.T) {
	const sni = "store.steampowered.com"
	b := realHello(t, sni)
	out, _ := Apply(b, config.Split, Options{MixCase: true})
	h, err := ParseClientHello(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(h.SNI, sni) {
		t.Fatalf("SNI = %q", h.SNI)
	}
	if h, _ := ParseClientHello(b); h.SNI != sni {
		t.Fatal("original hello was modified")
	}
}

func TestHTTPHostSplit(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: store.steampowered.com\r\nUser-Agent: x\r\n\r\n")
	_, cuts := Apply(req, config.Split, Options{})
	if len(cuts) != 1 {
		t.Fatalf("cuts = %v", cuts)
	}
	host := bytes.Index(req, []byte("store"))
	if c := cuts[0]; c <= host || c >= host+len("store.steampowered.com") {
		t.Fatalf("cut %d not inside host", c)
	}
}

func TestDirectUnchanged(t *testing.T) {
	b := realHello(t, "steampowered.com")
	out, cuts := Apply(b, config.Direct, Options{})
	if !bytes.Equal(out, b) || cuts != nil {
		t.Fatal("direct must pass data through")
	}
}

type recConn struct {
	net.Conn
	writes [][]byte
}

func (r *recConn) Write(b []byte) (int, error) {
	r.writes = append(r.writes, append([]byte(nil), b...))
	return len(b), nil
}

func TestConnSplitsFirstWriteOnly(t *testing.T) {
	b := realHello(t, "steampowered.com")
	rc := &recConn{}
	c := NewConn(rc, config.Split, Options{FirstByte: true})
	if n, err := c.Write(b); err != nil || n != len(b) {
		t.Fatalf("write = %d, %v", n, err)
	}
	c.Write([]byte("second"))
	if len(rc.writes) != 4 { // 3 segments + 1 pass-through
		t.Fatalf("writes = %d, want 4", len(rc.writes))
	}
	if got := bytes.Join(rc.writes[:3], nil); !bytes.Equal(got, b) {
		t.Fatal("segments do not reassemble to the hello")
	}
}
