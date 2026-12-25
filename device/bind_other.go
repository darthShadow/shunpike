//go:build !darwin

package device

import "errors"

// setBoundInterface binds a socket to an interface, which only Apple systems
// need.
func setBoundInterface(int, string, int) error {
	return errors.New("binding to an interface is not supported on this platform")
}
