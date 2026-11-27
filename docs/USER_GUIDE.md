# dpi-steam: user guide

dpi-steam is a small program for Windows 10 and 11 that lets Steam open when your internet provider blocks it. It runs quietly on your own PC. You don't need a VPN, an account or admin rights.

Some networks make the Steam store, community pages or login hang forever, or fail with "cannot connect". They do it by spotting the name "steampowered.com" in your connection. dpi-steam sends that name in small pieces so the block doesn't recognise it. Your connection still goes straight to Steam, and nothing is sent anywhere else.

---

## 1. Download

1. Go to the **Releases** page and open the latest version:
   https://github.com/ninhbuise/dpi-steaam/releases/latest
2. Download **`dpi-steam-<version>-windows-amd64.zip`**.
   On an ARM laptop (Snapdragon), download the `windows-arm64` zip instead.
3. Right-click the zip, choose **Extract All…**, and pick a folder you'll keep, for example `Documents\dpi-steam`.
   Don't run it from inside the zip.

The folder contains:

| File | What it does |
|---|---|
| `1 - Check Steam block.bat` | Tests your network and tells you what's blocked. Changes nothing. |
| `2 - Try it (until window closed).bat` | Runs dpi-steam while the window is open. |
| `3 - Install (start with Windows).bat` | Runs dpi-steam in the background, now and every time you log in. |
| `4 - Uninstall.bat` | Stops dpi-steam and puts everything back. |
| `dpi.exe` | The program itself. |
| `config.example.json` | Advanced settings (optional). |

### "Windows protected your PC"

dpi-steam isn't signed with a paid certificate, so Windows may warn you the first time you run it. Click **More info**, then **Run anyway**.
If your antivirus quarantines `dpi.exe`, restore it and add the folder as an exception. Tools that change how network traffic is sent are sometimes flagged even when they're safe. The full source code is on the GitHub page.

---

## 2. Check what's blocked (optional, about 1 minute)

Double-click **`1 - Check Steam block.bat`**. You'll see a table and a short **Diagnosis** at the bottom, for example:

```
Diagnosis:
  - TLS: SNI-based DPI detected; splitting the ClientHello defeats it.
    Suggested: rule strategy "split" for steam (the default).
```

- **"SNI-based DPI"** or **"DNS poisoning"**: dpi-steam fixes this. Continue to step 3.
- **"direct connections work"**: Steam isn't blocked right now. dpi-steam won't hurt, but you may not need it.
- **"Nothing local works"**: your network blocks Steam completely. See [Steam is still blocked](#steam-is-still-blocked) below.

---

## 3. Use it

### Option A: try it first

1. Close Steam completely (right-click the Steam icon near the clock, then **Exit Steam**).
2. Double-click **`2 - Try it (until window closed).bat`**. Keep the black window open.
3. Open Steam. The store and community should load.
4. When you're done, close the black window. Your normal settings come back.

### Option B: install it so it's always on (recommended)

1. Double-click **`3 - Install (start with Windows).bat`**.
2. Restart Steam.

That's it. dpi-steam now runs in the background with no window and starts by itself every time you log in to Windows.
It copies itself to `%LOCALAPPDATA%\dpi`, so you can delete the downloaded folder afterwards if you like. Keep it if you might want to uninstall with one click later.

---

## 4. Uninstall

Double-click **`4 - Uninstall.bat`**. This stops dpi-steam, removes it from startup and turns Windows' proxy setting back off.

If you deleted the folder, download the zip again and run `4 - Uninstall.bat` from it.

---

## Troubleshooting

### Websites or apps stopped working after I closed or removed dpi-steam
dpi-steam works by setting Windows' **proxy** setting. If it was force-closed (for example by Task Manager), that setting may still point at it. Fix it in either of these ways:
- Double-click **`4 - Uninstall.bat`**, or
- Open **Settings → Network & internet → Proxy**, and under **Manual proxy setup** turn **Use a proxy server** **Off**.

### Steam still doesn't load
- Restart Steam completely after starting or installing dpi-steam. Steam only reads the proxy setting when it starts.
- Check that dpi-steam is running: open the folder, click the address bar, type `cmd`, press Enter, then run `dpi.exe -status`.
- Look at the log in `%LOCALAPPDATA%\dpi\dpi.log`. Paste that path into the File Explorer address bar to open the folder.

### Steam is still blocked
If the check says **"Nothing local works"**, your network blocks Steam's servers completely, and no local trick can get around that. You need a route out of the network, for example Cloudflare's free **WARP** app:

1. Install WARP from https://one.one.one.one and open a terminal.
2. Run `warp-cli mode proxy`, then `warp-cli connect`.
3. In the dpi-steam folder, copy `config.example.json` to `config.json`. Open it in Notepad, set `"upstream": "127.0.0.1:40000"`, and save.
4. Run **`3 - Install (start with Windows).bat`** again so the new setting is picked up.

### Game downloads are slow or stuck
dpi-steam mainly fixes the store, community, login and web pages. If downloads are stuck, open **Steam → Settings → Downloads → Download Region** and pick a nearby region you haven't tried.

### Online games
dpi-steam doesn't change game traffic. If you can't connect to a game's servers, that's a separate problem.

---

## Questions

**Does this hide my IP or make me anonymous?** No. Your connection still goes directly to Steam from your own internet connection. dpi-steam only changes how the start of the connection looks to the filter.

**Does it slow down my internet?** No. Sites that aren't blocked are passed straight through.

**Does it collect any data?** No. It has no account, no telemetry and no server of its own. It looks up website addresses through Cloudflare's and Google's public secure DNS (1.1.1.1 and 8.8.8.8).

**Which version am I running?** Run `dpi.exe -version`.
