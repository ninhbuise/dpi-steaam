//go:build !windows

package sysproxy

import "errors"

var errUnsupported = errors.New("system proxy control is only supported on Windows")

// State is a snapshot of the proxy settings.
type State struct{}

func Enable(addr string) (State, error) { return State{}, errUnsupported }
func Restore(prev State) error          { return errUnsupported }
func Disable() error                    { return errUnsupported }
