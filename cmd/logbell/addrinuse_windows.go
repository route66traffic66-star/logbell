package main

import (
	"errors"
	"syscall"
)

// Windows reports a taken port with its own codes, not syscall.EADDRINUSE: WSAEADDRINUSE (10048) for the
// same address, and WSAEACCES (10013, "forbidden by its access permissions") when an exclusive bind meets
// another program holding one specific address of the port. Both mean the port is in use.
func addrInUse(err error) bool {
	return errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013)) || errors.Is(err, syscall.EADDRINUSE)
}
