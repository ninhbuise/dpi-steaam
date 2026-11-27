// Package evasion rewrites and fragments the first bytes of a connection
// (TLS ClientHello or HTTP request) so DPI middleboxes cannot match the
// destination hostname.
package evasion

import "errors"

// ErrNotClientHello is returned when the data does not start with a TLS
// handshake record carrying a ClientHello.
var ErrNotClientHello = errors.New("not a TLS ClientHello")

var errTruncated = errors.New("truncated ClientHello")

// Hello describes where the SNI hostname sits inside a raw ClientHello.
type Hello struct {
	SNI       string
	SNIOffset int // offset of the hostname bytes in the raw data
	SNILen    int
}

// RecordLen returns the full length (header + payload) of the TLS record at
// the start of b, or -1 if b does not start with a handshake record header.
func RecordLen(b []byte) int {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return -1
	}
	return 5 + u16(b[3:5])
}

func u16(b []byte) int { return int(b[0])<<8 | int(b[1]) }

// ParseClientHello finds the SNI in a raw TLS ClientHello record. A hello
// without an SNI extension returns a zero Hello and nil error.
func ParseClientHello(b []byte) (Hello, error) {
	n := RecordLen(b)
	if n < 0 {
		return Hello{}, ErrNotClientHello
	}
	const base = 5
	p := b[base:]
	if len(p) > n-base {
		p = p[:n-base]
	}
	if len(p) < 4 || p[0] != 0x01 { // handshake type client_hello
		return Hello{}, ErrNotClientHello
	}

	pos := 4 + 2 + 32 // handshake header, legacy_version, random
	need := func(k int) bool { return pos+k <= len(p) }

	if !need(1) {
		return Hello{}, errTruncated
	}
	pos += 1 + int(p[pos]) // session id
	if !need(2) {
		return Hello{}, errTruncated
	}
	pos += 2 + u16(p[pos:]) // cipher suites
	if !need(1) {
		return Hello{}, errTruncated
	}
	pos += 1 + int(p[pos]) // compression methods
	if !need(2) {
		return Hello{}, nil // no extensions at all
	}
	end := pos + 2 + u16(p[pos:])
	pos += 2
	if end > len(p) {
		end = len(p)
	}

	for pos+4 <= end {
		typ, l := u16(p[pos:]), u16(p[pos+2:])
		pos += 4
		if typ == 0x0000 { // server_name
			// server_name_list length (2), name_type (1), host_name length (2)
			if pos+5 > end || p[pos+2] != 0 {
				return Hello{}, errTruncated
			}
			nl := u16(p[pos+3:])
			start := pos + 5
			if start+nl > len(p) {
				return Hello{}, errTruncated
			}
			return Hello{SNI: string(p[start : start+nl]), SNIOffset: base + start, SNILen: nl}, nil
		}
		pos += l
	}
	return Hello{}, nil
}
