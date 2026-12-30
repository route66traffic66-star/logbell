//go:build windows

package syslog

import (
	"net"
	"syscall"
)

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, defined by Windows as the complement of SO_REUSEADDR.
const soExclusiveAddrUse = -5

// listenConfig keeps a port for this program alone. Without it Windows lets a wildcard address and one
// specific address share a port, so part of the logs would go to the other program and nothing would say so.
func listenConfig() net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
		}); e != nil {
			return e
		}
		return err
	}}
}
