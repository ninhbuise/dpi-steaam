//go:build windows

// Package sysproxy sets and restores the Windows (WinINet) system proxy for
// the current user. Browsers and the Steam client's web views use it.
package sysproxy

import (
	"syscall"

	"dpi/internal/winreg"
)

const keyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// Bypass list: never send local/LAN traffic to the proxy.
const defaultOverride = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*"

var (
	wininet             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptW = wininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

// State is a snapshot of the proxy settings.
type State struct {
	Enable      uint32
	Server      string
	HasServer   bool
	Override    string
	HasOverride bool
}

// Get reads the current settings.
func Get() (State, error) {
	k, err := winreg.Open(keyPath)
	if err != nil {
		return State{}, err
	}
	defer k.Close()

	var st State
	if st.Enable, _, err = k.DWORD("ProxyEnable"); err != nil {
		return st, err
	}
	if st.Server, st.HasServer, err = k.String("ProxyServer"); err != nil {
		return st, err
	}
	if st.Override, st.HasOverride, err = k.String("ProxyOverride"); err != nil {
		return st, err
	}
	return st, nil
}

// Set writes st and notifies running applications.
func Set(st State) error {
	k, err := winreg.Open(keyPath)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWORD("ProxyEnable", st.Enable); err != nil {
		return err
	}
	if st.HasServer {
		err = k.SetString("ProxyServer", st.Server)
	} else {
		err = k.Delete("ProxyServer")
	}
	if err != nil {
		return err
	}
	if st.HasOverride {
		err = k.SetString("ProxyOverride", st.Override)
	} else {
		err = k.Delete("ProxyOverride")
	}
	if err != nil {
		return err
	}
	refresh()
	return nil
}

// Enable points the system proxy at addr (host:port) and returns the
// previous settings so they can be restored.
func Enable(addr string) (prev State, err error) {
	prev, err = Get()
	if err != nil {
		return prev, err
	}
	if prev.Enable != 0 && prev.Server == addr {
		// Left over from a dpi run that was killed (e.g. at logoff) before
		// it could restore. Restoring that would point at a dead proxy.
		prev.Enable = 0
	}
	err = Set(State{Enable: 1, Server: addr, HasServer: true, Override: defaultOverride, HasOverride: true})
	return prev, err
}

// Restore writes back settings returned by Enable.
func Restore(prev State) error { return Set(prev) }

// Disable turns the system proxy off, keeping the other values.
func Disable() error {
	st, err := Get()
	if err != nil {
		return err
	}
	st.Enable = 0
	return Set(st)
}

func refresh() {
	procInternetSetOptW.Call(0, internetOptionSettingsChanged, 0, 0)
	procInternetSetOptW.Call(0, internetOptionRefresh, 0, 0)
}
