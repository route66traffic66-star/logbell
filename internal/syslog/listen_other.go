//go:build !windows

package syslog

import "net"

// listenConfig is the plain one: other systems already refuse a second bind of the same port.
func listenConfig() net.ListenConfig { return net.ListenConfig{} }
