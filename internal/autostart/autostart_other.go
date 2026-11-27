//go:build !windows

package autostart

import "errors"

var errUnsupported = errors.New("autostart is only supported on Windows")

// Status describes the current installation.
type Status struct {
	Installed bool
	Command   string
	Running   bool
	Dir       string
}

func Dir() (string, error)                                     { return "", errUnsupported }
func Install(configPath string, args []string) (Status, error) { return Status{}, errUnsupported }
func Uninstall() error                                         { return errUnsupported }
func Get() (Status, error)                                     { return Status{}, errUnsupported }
