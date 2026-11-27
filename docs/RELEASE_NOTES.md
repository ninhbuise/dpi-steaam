Lets Steam open on networks that block it, for Windows 10 and 11. dpi-steam runs quietly on your own PC. You don't need a VPN, an account or admin rights.

## Download

| File | For |
|---|---|
| **`dpi-steam-{{VERSION}}-windows-amd64.zip`** | **Most PCs, download this one.** Includes double-click helpers and the guide. |
| `dpi-steam-{{VERSION}}-windows-arm64.zip` | ARM laptops (Snapdragon). |
| `dpi-steam-{{VERSION}}-windows-*.exe` | Just the program, for command-line users. |
| `SHA256SUMS.txt` | Checksums to verify the downloads. |

## Quick start

1. Extract the zip to a folder you'll keep.
2. Double-click **`3 - Install (start with Windows).bat`**.
3. Restart Steam.

To remove it, double-click **`4 - Uninstall.bat`**.

If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**. The program isn't code-signed.

Full instructions and troubleshooting: [User guide](https://github.com/ninhbuise/dpi-steaam/blob/main/docs/USER_GUIDE.md)

## What's in {{VERSION}}

- Gets around DNS tampering, by looking up addresses over encrypted DNS (Cloudflare and Google).
- Gets around blocks that spot the Steam name in a connection (SNI-based DPI), by splitting the first message of the connection into pieces.
- Tries another method automatically if the first one fails, and remembers what works.
- Optional route through a SOCKS5 proxy (for example Cloudflare WARP) for networks that block Steam's servers completely.
- One-click install to start with Windows, plus a network check (`-probe`).
