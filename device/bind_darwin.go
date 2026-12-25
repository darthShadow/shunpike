package device

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// setBoundInterface binds the socket fd of a dial on network to the interface
// of index.
func setBoundInterface(fd int, network string, index int) error {
	level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if strings.HasSuffix(network, "6") {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	if err := unix.SetsockoptInt(fd, level, option, index); err != nil {
		return fmt.Errorf("bind to interface %d: %w", index, err)
	}
	return nil
}
