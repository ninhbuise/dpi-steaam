// Package probe diagnoses how Steam is blocked on the current network by
// trying each layer (system DNS, DoH, direct TLS, split TLS, upstream).
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"text/tabwriter"
	"time"

	"dpi/internal/config"
	"dpi/internal/dns"
	"dpi/internal/evasion"
	"dpi/internal/upstream"
)

// Hosts probed by default.
var Hosts = []string{
	"store.steampowered.com",
	"api.steampowered.com",
	"login.steampowered.com",
	"steamcommunity.com",
	"cdn.akamai.steamstatic.com",
	"steamcdn-a.akamaihd.net",
}

type result struct {
	ok  bool
	msg string
}

func (r result) String() string { return r.msg }

type row struct {
	host                   string
	sysDNS, dohDNS         string
	sysTLS, direct         result
	split, tlsrec, upstrem result
	hasUpstream            bool
}

// Run probes every host and writes a table plus a recommendation to w.
func Run(ctx context.Context, cfg *config.Config, res *dns.Resolver, opts evasion.Options, w io.Writer) {
	fmt.Fprintln(w, "Probing Steam reachability (each TLS test times out after 6s)...")
	fmt.Fprintln(w)

	var rows []row
	for _, h := range Hosts {
		rows = append(rows, probeHost(ctx, cfg, res, opts, h))
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := "HOST\tSYSTEM DNS\tDoH DNS\tTLS@SYS-IP\tDIRECT\tSPLIT\tTLSREC"
	if cfg.Upstream != "" {
		header += "\tUPSTREAM"
	}
	fmt.Fprintln(tw, header)
	for _, r := range rows {
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s", r.host, r.sysDNS, r.dohDNS, r.sysTLS, r.direct, r.split, r.tlsrec)
		if r.hasUpstream {
			line += "\t" + r.upstrem.String()
		}
		fmt.Fprintln(tw, line)
	}
	tw.Flush()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "TLS@SYS-IP = direct TLS to the IP your ISP's DNS returned; DIRECT/SPLIT/TLSREC use the DoH IP.")
	fmt.Fprintln(w)
	recommend(w, rows, cfg)
}

func probeHost(ctx context.Context, cfg *config.Config, res *dns.Resolver, opts evasion.Options, host string) row {
	r := row{host: host, hasUpstream: cfg.Upstream != ""}

	lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	sysIPs, err := net.DefaultResolver.LookupIP(lctx, "ip4", host)
	cancel()
	r.sysDNS = ipsOrErr(sysIPs, err)

	lctx, cancel = context.WithTimeout(ctx, 8*time.Second)
	dohIPs, err := res.LookupDoH(lctx, host)
	cancel()
	r.dohDNS = ipsOrErr(dohIPs, err)

	direct := func(ips []net.IP) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			if len(ips) == 0 {
				return nil, errors.New("no ip")
			}
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), "443"))
		}
	}

	r.sysTLS = tryTLS(ctx, direct(sysIPs), host, config.Direct, opts)
	ips := dohIPs
	if len(ips) == 0 {
		ips = sysIPs
	}
	r.direct = tryTLS(ctx, direct(ips), host, config.Direct, opts)
	r.split = tryTLS(ctx, direct(ips), host, config.Split, opts)
	r.tlsrec = tryTLS(ctx, direct(ips), host, config.TLSRec, opts)
	if r.hasUpstream {
		r.upstrem = tryTLS(ctx, func(ctx context.Context) (net.Conn, error) {
			return upstream.Dial(ctx, cfg.Upstream, host, 443)
		}, host, config.Upstream, opts)
	}
	return r
}

func ipsOrErr(ips []net.IP, err error) string {
	if err != nil {
		return "FAIL"
	}
	if len(ips) == 0 {
		return "none"
	}
	s := ips[0].String()
	if len(ips) > 1 {
		s += fmt.Sprintf(" +%d", len(ips)-1)
	}
	return s
}

func tryTLS(ctx context.Context, dial func(context.Context) (net.Conn, error), sni string, st config.Strategy, opts evasion.Options) result {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := dial(ctx)
	if err != nil {
		return result{msg: "FAIL " + classify(err)}
	}
	defer conn.Close()
	if st == config.Split || st == config.TLSRec {
		conn = evasion.NewConn(conn, st, opts)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: sni, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		return result{msg: "FAIL " + classify(err)}
	}
	return result{ok: true, msg: fmt.Sprintf("ok %dms", time.Since(start).Milliseconds())}
}

func classify(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		return "bad-cert(MITM?)"
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "reset") || strings.Contains(s, "forcibly closed"):
		return "reset"
	case strings.Contains(s, "refused"):
		return "refused"
	case errors.Is(err, io.EOF) || strings.Contains(s, "eof"):
		return "eof"
	case strings.Contains(s, "no ip"):
		return "no-ip"
	}
	if len(s) > 24 {
		s = s[:24]
	}
	return s
}

func recommend(w io.Writer, rows []row, cfg *config.Config) {
	var dnsPoison, directOK, splitOK, tlsrecOK, upOK, n int
	for _, r := range rows {
		n++
		// Poisoning only if the ISP's IP fails where the DoH IP works with
		// the very same (direct) method; otherwise the failure is DPI.
		if !r.sysTLS.ok && r.direct.ok {
			dnsPoison++
		}
		if r.direct.ok {
			directOK++
		}
		if r.split.ok {
			splitOK++
		}
		if r.tlsrec.ok {
			tlsrecOK++
		}
		if r.upstrem.ok {
			upOK++
		}
	}

	fmt.Fprintln(w, "Diagnosis:")
	if dnsPoison > 0 {
		fmt.Fprintf(w, "  - DNS: %d/%d hosts fail at the ISP's IP but work at the DoH IP -> DNS poisoning. DoH (always on) fixes this.\n", dnsPoison, n)
	}
	switch {
	case directOK == n:
		fmt.Fprintln(w, "  - TLS: direct connections work. Running dpi with DoH alone should be enough.")
		fmt.Fprintln(w, "    Suggested: rule strategy \"direct\" for steam.")
	case splitOK == n:
		fmt.Fprintln(w, "  - TLS: SNI-based DPI detected; splitting the ClientHello defeats it.")
		fmt.Fprintln(w, "    Suggested: rule strategy \"split\" for steam (the default).")
	case tlsrecOK == n:
		fmt.Fprintln(w, "  - TLS: DPI reassembles TCP but not TLS records.")
		fmt.Fprintln(w, "    Suggested: rule strategy \"tlsrec\" for steam.")
	case cfg.Upstream != "" && upOK == n:
		fmt.Fprintln(w, "  - TLS: local tricks fail but the upstream works -> IP-level block.")
		fmt.Fprintln(w, "    Suggested: rule strategy \"upstream\" for steam.")
	case directOK+splitOK+tlsrecOK+upOK > 0:
		fmt.Fprintln(w, "  - Mixed results. Keep auto_fallback on; dpi will learn the working strategy per host.")
	default:
		fmt.Fprintln(w, "  - Nothing local works: Steam's IPs are probably blocked outright.")
		if cfg.Upstream == "" {
			fmt.Fprintln(w, "    Set \"upstream\" to a SOCKS5 proxy, e.g. Cloudflare WARP in proxy mode")
			fmt.Fprintln(w, "    (warp-cli mode proxy -> 127.0.0.1:40000) or an SSH tunnel (ssh -D 1080 you@vps).")
		}
	}
}
