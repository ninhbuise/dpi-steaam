// Command dpi is a local HTTP/SOCKS5 proxy that gets Steam past DNS
// poisoning and SNI-based DPI using DoH and ClientHello fragmentation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"dpi/internal/autostart"
	"dpi/internal/config"
	"dpi/internal/dns"
	"dpi/internal/evasion"
	"dpi/internal/probe"
	"dpi/internal/proxy"
	"dpi/internal/router"
	"dpi/internal/sysproxy"
)

// version is set at build time: -ldflags "-X main.version=1.0.0".
var version = "dev"

func main() {
	cfgPath := flag.String("config", "", "config file (default: config.json next to dpi.exe, else in the current folder)")
	sys := flag.Bool("sysproxy", false, "set the Windows system proxy while running (restored on exit)")
	unset := flag.Bool("unset", false, "turn the Windows system proxy off and exit (use if dpi was killed while -sysproxy was on)")
	doProbe := flag.Bool("probe", false, "test how Steam is blocked on this network and exit")
	printCfg := flag.Bool("print-config", false, "print the effective config as JSON and exit")
	verbose := flag.Bool("v", false, "verbose (debug) logging")
	logPath := flag.String("log", "", "write the log to this file instead of the console")
	install := flag.Bool("install", false, "start dpi silently at Windows logon (with -sysproxy) and start it now")
	uninstall := flag.Bool("uninstall", false, "remove the logon autostart, stop the background dpi and turn the system proxy off")
	status := flag.Bool("status", false, "show whether autostart is installed and running")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("dpi-steam", version)
		return
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	var logOut io.Writer = os.Stderr
	if *logPath != "" {
		f, err := openLog(*logPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "open log:", err)
			os.Exit(1)
		}
		defer f.Close()
		logOut = f
	}
	log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: level}))

	switch {
	case *status:
		printStatus()
		return
	case *uninstall:
		if err := autostart.Uninstall(); err != nil {
			fatal(log, "uninstall", err)
		}
		if err := sysproxy.Disable(); err != nil {
			fatal(log, "disable system proxy", err)
		}
		fmt.Println("Autostart removed, background dpi stopped, system proxy turned off.")
		return
	}

	if *unset {
		if err := sysproxy.Disable(); err != nil {
			fatal(log, "disable system proxy", err)
		}
		fmt.Println("System proxy turned off.")
		return
	}

	path := findConfig(*cfgPath)
	cfg, found, err := config.Load(path)
	if err != nil {
		fatal(log, "load config", err)
	}
	if !found {
		if *cfgPath != "" {
			fatal(log, "load config", fmt.Errorf("%s does not exist", path))
		}
		log.Info("no config file found, using built-in defaults", "looked_for", path)
	}

	if *install {
		dir, err := autostart.Dir()
		if err != nil {
			fatal(log, "install", err)
		}
		src := ""
		if found {
			src = path
		}
		args := []string{"-sysproxy", "-log", filepath.Join(dir, "dpi.log")}
		if *verbose {
			args = append(args, "-v")
		}
		if _, err := autostart.Install(src, args); err != nil {
			fatal(log, "install", err)
		}
		if src != "" {
			fmt.Println("Config copied from", src)
		} else {
			fmt.Println("No config.json found; the background dpi uses built-in defaults.")
		}
		printStatus()
		fmt.Println("\nRe-run 'dpi -install' after rebuilding dpi.exe or editing config.json.")
		return
	}

	if *printCfg {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(cfg)
		return
	}

	res := dns.New(cfg.DoH, cfg.SystemDNSFallback)
	opts := evasion.OptionsFrom(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *doProbe {
		probe.Run(ctx, cfg, res, opts, os.Stdout)
		return
	}

	log.Info("dpi-steam starting", "version", version)
	srv := proxy.New(cfg, res, router.New(cfg), opts, log)
	var listeners []net.Listener

	if cfg.HTTPListen != "" {
		ln, err := net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			fatal(log, "listen http (is dpi already running in the background? check with -status)", err)
		}
		listeners = append(listeners, ln)
		go func() {
			if err := srv.ServeHTTP(ln); err != nil {
				log.Error("http proxy stopped", "err", err)
				stop()
			}
		}()
		log.Info("HTTP proxy listening", "addr", ln.Addr())
	}
	if cfg.SOCKSListen != "" {
		ln, err := net.Listen("tcp", cfg.SOCKSListen)
		if err != nil {
			fatal(log, "listen socks5", err)
		}
		listeners = append(listeners, ln)
		go func() {
			if err := srv.ServeSOCKS(ln); err != nil {
				log.Error("socks5 proxy stopped", "err", err)
				stop()
			}
		}()
		log.Info("SOCKS5 proxy listening", "addr", ln.Addr())
	}

	if *sys {
		if cfg.HTTPListen == "" {
			fatal(log, "sysproxy", fmt.Errorf("-sysproxy needs http_listen"))
		}
		prev, err := sysproxy.Enable(cfg.HTTPListen)
		if err != nil {
			fatal(log, "enable system proxy", err)
		}
		log.Info("Windows system proxy set; it is restored when dpi exits (Ctrl+C)")
		defer func() {
			if err := sysproxy.Restore(prev); err != nil {
				log.Error("restore system proxy failed; run 'dpi -unset'", "err", err)
			} else {
				log.Info("system proxy restored")
			}
		}()
	} else {
		log.Info("Windows proxy NOT changed: point apps at the addresses above, or use -sysproxy / -install")
	}

	<-ctx.Done()
	log.Info("shutting down")
	for _, ln := range listeners {
		ln.Close()
	}
}

func findConfig(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "config.json")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "config.json"
}

// openLog opens path for appending, starting over once it exceeds 5 MB.
func openLog(path string) (*os.File, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > 5<<20 {
		os.Rename(path, path+".old")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}

func printStatus() {
	st, err := autostart.Get()
	if err != nil {
		fmt.Println("status:", err)
		return
	}
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Println("Autostart installed:", yes[st.Installed])
	if st.Installed {
		fmt.Println("  command:", st.Command)
	}
	fmt.Println("Background dpi running:", yes[st.Running])
	fmt.Println("Files and log:", st.Dir)
}

func fatal(log *slog.Logger, what string, err error) {
	log.Error(what, "err", err)
	os.Exit(1)
}
