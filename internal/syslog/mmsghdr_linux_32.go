//go:build linux && (386 || arm || mips || mipsle)

package syslog

import "unsafe"

// On 32-bit Linux msghdr has no padding, and the length fields are 32-bit.
var _ = [1]struct{}{}[unsafe.Sizeof(msghdr{})-28]
var _ = [1]struct{}{}[unsafe.Offsetof(msghdr{}.iov)-8]
var _ = [1]struct{}{}[unsafe.Sizeof(mmsghdr{})-32]
