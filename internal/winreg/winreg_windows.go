//go:build windows

// Package winreg is a minimal HKEY_CURRENT_USER registry helper built on
// syscall, so dpi needs no third-party modules.
package winreg

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW = advapi32.NewProc("RegDeleteValueW")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
)

const (
	regSZ    = 1
	regDWORD = 4
)

// Key is an open HKCU subkey.
type Key struct{ h syscall.Handle }

// Open opens (creating if needed) HKCU\path for reading and writing.
func Open(path string) (*Key, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var h syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(p)), 0, 0, 0,
		uintptr(syscall.KEY_READ|syscall.KEY_SET_VALUE), 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return &Key{h}, nil
}

// Close closes the key.
func (k *Key) Close() error { return syscall.RegCloseKey(k.h) }

// DWORD reads a REG_DWORD; ok is false if the value does not exist.
func (k *Key) DWORD(name string) (v uint32, ok bool, err error) {
	np, _ := syscall.UTF16PtrFromString(name)
	var typ uint32
	n := uint32(4)
	err = syscall.RegQueryValueEx(k.h, np, nil, &typ, (*byte)(unsafe.Pointer(&v)), &n)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return 0, false, nil
	}
	return v, err == nil, err
}

// String reads a REG_SZ; ok is false if the value does not exist.
func (k *Key) String(name string) (s string, ok bool, err error) {
	np, _ := syscall.UTF16PtrFromString(name)
	var typ, n uint32
	err = syscall.RegQueryValueEx(k.h, np, nil, &typ, nil, &n)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if n == 0 {
		return "", true, nil
	}
	buf := make([]uint16, n/2+1)
	if err := syscall.RegQueryValueEx(k.h, np, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil {
		return "", false, err
	}
	return syscall.UTF16ToString(buf), true, nil
}

// SetDWORD writes a REG_DWORD.
func (k *Key) SetDWORD(name string, v uint32) error {
	np, _ := syscall.UTF16PtrFromString(name)
	r, _, _ := procRegSetValueExW.Call(uintptr(k.h), uintptr(unsafe.Pointer(np)), 0, regDWORD,
		uintptr(unsafe.Pointer(&v)), 4)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// SetString writes a REG_SZ.
func (k *Key) SetString(name, s string) error {
	np, _ := syscall.UTF16PtrFromString(name)
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return err
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(k.h), uintptr(unsafe.Pointer(np)), 0, regSZ,
		uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// Delete removes a value; a missing value is not an error.
func (k *Key) Delete(name string) error {
	np, _ := syscall.UTF16PtrFromString(name)
	r, _, _ := procRegDeleteValueW.Call(uintptr(k.h), uintptr(unsafe.Pointer(np)))
	if r != 0 && syscall.Errno(r) != syscall.ERROR_FILE_NOT_FOUND {
		return syscall.Errno(r)
	}
	return nil
}
