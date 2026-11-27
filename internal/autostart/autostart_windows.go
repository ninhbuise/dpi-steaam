//go:build windows

// Package autostart installs dpi to run silently at Windows logon.
//
// Install copies the running dpi.exe to %LOCALAPPDATA%\dpi\dpi-bg.exe with
// its PE subsystem switched from console to GUI, so the copy starts with no
// window, and registers it under HKCU\...\CurrentVersion\Run (no admin
// rights needed).
package autostart

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dpi/internal/winreg"
)

const (
	runKey    = `Software\Microsoft\Windows\CurrentVersion\Run`
	valueName = "dpi"
	bgExe     = "dpi-bg.exe"

	createNoWindow  = 0x08000000
	detachedProcess = 0x00000008
)

// Dir is where the background copy, its config and log live.
func Dir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", errors.New("LOCALAPPDATA is not set")
	}
	return filepath.Join(base, "dpi"), nil
}

// Status describes the current installation.
type Status struct {
	Installed bool   // Run value present
	Command   string // Run value
	Running   bool   // dpi-bg.exe process exists
	Dir       string
}

// Install copies the current executable and config, registers it to run at
// logon and starts it now. configPath may be empty (built-in defaults).
// args are passed to the background instance.
func Install(configPath string, args []string) (Status, error) {
	dir, err := Dir()
	if err != nil {
		return Status{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Status{}, err
	}
	self, err := os.Executable()
	if err != nil {
		return Status{}, err
	}

	// A running copy keeps the exe locked.
	stop()

	dst := filepath.Join(dir, bgExe)
	if err := copyAsGUI(self, dst); err != nil {
		return Status{}, fmt.Errorf("copy executable: %w", err)
	}

	dstCfg := filepath.Join(dir, "config.json")
	if configPath != "" {
		if same(configPath, dstCfg) {
			// already in place
		} else if err := copyFile(configPath, dstCfg); err != nil {
			return Status{}, fmt.Errorf("copy config: %w", err)
		}
	} else {
		// Don't let a stale config from an earlier install win.
		os.Remove(dstCfg)
	}

	cmdline := quote(dst)
	for _, a := range args {
		cmdline += " " + quote(a)
	}
	k, err := winreg.Open(runKey)
	if err != nil {
		return Status{}, err
	}
	err = k.SetString(valueName, cmdline)
	k.Close()
	if err != nil {
		return Status{}, fmt.Errorf("register Run key: %w", err)
	}

	cmd := exec.Command(dst, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow | detachedProcess}
	if err := cmd.Start(); err != nil {
		return Status{}, fmt.Errorf("start background instance: %w", err)
	}
	cmd.Process.Release()

	time.Sleep(500 * time.Millisecond)
	return Get()
}

// Uninstall removes the Run value, stops the background instance and
// deletes its files (the log is kept).
func Uninstall() error {
	k, err := winreg.Open(runKey)
	if err != nil {
		return err
	}
	err = k.Delete(valueName)
	k.Close()
	if err != nil {
		return err
	}
	stop()
	if dir, err := Dir(); err == nil {
		os.Remove(filepath.Join(dir, bgExe))
		os.Remove(filepath.Join(dir, "config.json"))
	}
	return nil
}

// Get reports the installation status.
func Get() (Status, error) {
	dir, _ := Dir()
	st := Status{Dir: dir}
	k, err := winreg.Open(runKey)
	if err != nil {
		return st, err
	}
	defer k.Close()
	st.Command, st.Installed, err = k.String(valueName)
	if err != nil {
		return st, err
	}
	st.Running = running()
	return st, nil
}

func running() bool {
	out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq "+bgExe, "/NH").Output()
	return err == nil && strings.Contains(strings.ToLower(string(out)), bgExe)
}

func stop() {
	if !running() {
		return
	}
	exec.Command("taskkill", "/F", "/IM", bgExe).Run()
	for i := 0; i < 20 && running(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
}

// copyAsGUI copies a PE executable, setting its subsystem to
// IMAGE_SUBSYSTEM_WINDOWS_GUI (2) so it runs without a console window.
func copyAsGUI(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	off, err := subsystemOffset(b)
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint16(b[off:], 2)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// subsystemOffset returns the file offset of the Subsystem field in the PE
// optional header (same position for PE32 and PE32+).
func subsystemOffset(b []byte) (int, error) {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return 0, errors.New("not a PE file")
	}
	pe := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if pe+24+70 > len(b) || string(b[pe:pe+4]) != "PE\x00\x00" {
		return 0, errors.New("bad PE header")
	}
	opt := pe + 24
	if m := binary.LittleEndian.Uint16(b[opt:]); m != 0x10b && m != 0x20b {
		return 0, fmt.Errorf("unknown optional header magic %#x", m)
	}
	return opt + 68, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func same(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && strings.EqualFold(aa, bb)
}

func quote(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}
