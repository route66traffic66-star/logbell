//go:build !linux

package syslog

import "net"

// serveUDPBatch is for Linux only; elsewhere the socket is read one datagram at a time.
func serveUDPBatch(net.PacketConn, *Pipeline) bool { return false }
