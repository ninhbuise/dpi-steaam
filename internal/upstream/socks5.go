// Package upstream dials destinations through a SOCKS5 proxy (for example
// Cloudflare WARP in proxy mode, or an SSH -D tunnel to a VPS).
package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Dial connects to host:port through the SOCKS5 proxy at proxyAddr
// ("127.0.0.1:40000" or "socks5://127.0.0.1:40000"). The hostname is sent
// to the proxy, so DNS is resolved on the far side.
func Dial(ctx context.Context, proxyAddr, host string, port int) (net.Conn, error) {
	proxyAddr = strings.TrimPrefix(strings.TrimPrefix(proxyAddr, "socks5h://"), "socks5://")
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: %w", proxyAddr, err)
	}
	if err := handshake(c, host, port); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream %s: %w", proxyAddr, err)
	}
	return c, nil
}

func handshake(c net.Conn, host string, port int) error {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	defer c.SetDeadline(time.Time{})

	if _, err := c.Write([]byte{5, 1, 0}); err != nil { // no auth
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 5 || resp[1] != 0 {
		return errors.New("proxy refused no-auth method")
	}

	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(append(req, 1), ip4...)
		} else {
			req = append(append(req, 4), ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("hostname too long")
		}
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return err
	}
	if hdr[1] != 0 {
		return fmt.Errorf("connect failed, reply code %d", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return err
		}
		skip = int(l[0])
	default:
		return fmt.Errorf("bad address type %d", hdr[3])
	}
	_, err := io.CopyN(io.Discard, c, int64(skip+2))
	return err
}
