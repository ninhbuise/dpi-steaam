# dpi

A small local proxy for Windows that gets Steam past network blocks:

1. **DNS poisoning**: every hostname is resolved over DNS-over-HTTPS (Cloudflare / Google, reached by IP).
2. **SNI-based DPI**: the TLS ClientHello is split into several TCP segments (and optionally two TLS records), with a cut in the middle of the hostname, so the filter can't match `steampowered.com`.
3. **IP blocks**: connections can go through an upstream SOCKS5 proxy (Cloudflare WARP proxy mode, `ssh -D` to a VPS, ...).

With `auto_fallback` on, dpi tries strategies in order (`split → direct → tlsrec → upstream` for Steam) until the server answers. It then remembers the one that worked for each host.

It's a single `.exe` built from the Go standard library only, with no drivers and no admin rights needed.

## Download (end users)

Get the latest zip from [Releases](https://github.com/ninhbuise/dpi-steaam/releases/latest) and follow the [user guide](docs/USER_GUIDE.md).

## Release

Push a version tag. [.github/workflows/release.yml](.github/workflows/release.yml) tests, builds `windows-amd64` and `windows-arm64`, and publishes the release:

```powershell
git tag 1.0.1
git push origin 1.0.1
```

## Build

```powershell
go build -ldflags "-s -w" -o dpi.exe ./cmd/dpi
go test ./...
```

## Use

```powershell
# 1. Find out what is blocked
.\dpi.exe -probe

# 2. Run the proxy and point Windows at it (restored on Ctrl+C / window close)
.\dpi.exe -sysproxy

# If dpi was killed hard while -sysproxy was on and the internet seems broken:
.\dpi.exe -unset
```

Then restart Steam so it picks up the system proxy.

### Start automatically at logon

```powershell
.\dpi.exe -install     # run silently at every logon (with -sysproxy), and start it now
.\dpi.exe -status      # installed? running?
.\dpi.exe -uninstall   # remove autostart, stop it, turn the system proxy off
```

`-install` copies dpi to `%LOCALAPPDATA%\dpi\dpi-bg.exe`, with its PE header switched to a windowless (GUI) program, so no console window opens. If there's a `config.json`, it's copied there as well. The copy is registered under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, so no admin rights are needed. The log goes to `%LOCALAPPDATA%\dpi\dpi.log`.

Run `-install` again after rebuilding `dpi.exe` or editing `config.json`.

When Windows shuts down, the background dpi is killed before it can restore the proxy setting. The setting stays pointed at `127.0.0.1:8881`, and dpi takes it over again at the next logon. If dpi ever fails to start, apps that use the system proxy lose internet until you run `dpi -uninstall` (or `dpi -unset`).

| Flag | Meaning |
|---|---|
| `-probe` | Test system DNS vs DoH, and direct / split / tlsrec / upstream TLS, for several Steam hosts. Prints a diagnosis. |
| `-sysproxy` | Set the Windows system proxy to `http_listen` while running. |
| `-unset` | Turn the Windows system proxy off and exit. |
| `-install` / `-uninstall` / `-status` | Manage running at logon (see above). |
| `-log path` | Write the log to a file. |
| `-config path` | Config file. Default: `config.json` next to `dpi.exe`, else the current folder. If none is found, built-in defaults are used. |
| `-print-config` | Print the effective config. |
| `-v` | Debug logging (shows which strategy each connection used). |

Without `-sysproxy` you can point individual apps at `127.0.0.1:8881` (HTTP) or `127.0.0.1:8882` (SOCKS5).

Test with curl:

```powershell
curl.exe -I -x http://127.0.0.1:8881 https://store.steampowered.com
```

## Configuration

Copy `config.example.json` to `config.json` next to `dpi.exe`.

| Key | Default | |
|---|---|---|
| `http_listen` / `socks_listen` | `127.0.0.1:8881` / `:8882` | Empty string disables that listener. |
| `doh` | Cloudflare, Google | DoH JSON endpoints. Use IP-based URLs. |
| `system_dns_fallback` | `true` | Use the ISP resolver if all DoH servers fail. |
| `upstream` | `""` | SOCKS5 `host:port` for the `upstream` strategy. |
| `default_strategy` | `direct` | For hosts no rule matches. |
| `auto_fallback` | `true` | Try the other strategies when the first one gets no TLS reply. |
| `split.delay_ms` | `5` | Pause between segments. |
| `split.first_byte` | `true` | Also cut after the first byte. |
| `split.sni_mixcase` | `false` | Randomise the SNI letter case. |
| `rules` | Steam → `split` | `{name, strategy, domains}`. Matches a domain and its subdomains. |

Strategies: `direct`, `split`, `tlsrec`, `upstream`.

### If nothing local works (IP block)

Install Cloudflare WARP and switch it to proxy mode (`warp-cli mode proxy`, listens on `127.0.0.1:40000`), then set:

```json
"upstream": "127.0.0.1:40000"
```

and either set the Steam rule's strategy to `upstream` or leave `auto_fallback` on.

## Notes and limits

- Only the Steam client's traffic that respects the Windows system proxy goes through dpi. That covers the store, community, login and web views. Game downloads mostly use plain HTTP to the CDN and are covered by the DoH fix. If downloads are still blocked, try a different download region in Steam settings.
- Game servers (UDP) are not proxied.
- QUIC/HTTP3 isn't handled. Browsers fall back to TCP through the proxy.

## Layout

```
cmd/dpi/            entry point, flags
internal/config/    config + Steam domain list
internal/dns/       DoH resolver with cache
internal/evasion/   ClientHello parser, TCP / TLS-record splitting
internal/router/    strategy chain per host, learning
internal/proxy/     HTTP CONNECT + plain HTTP, SOCKS5, tunnel with fallback
internal/upstream/  SOCKS5 client
internal/sysproxy/  Windows system proxy (registry + WinINet refresh)
internal/autostart/ -install / -uninstall (Run key, windowless copy)
internal/winreg/    minimal HKCU registry helper
internal/probe/     -probe diagnostics
```
