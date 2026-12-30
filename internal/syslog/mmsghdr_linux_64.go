//go:build linux && (amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64 || s390x || mips64 || mips64le)

package syslog

import "unsafe"

// On 64-bit Linux the two 32-bit fields of msghdr are followed by padding, and the length fields are 64-bit.
var _ = [1]struct{}{}[unsafe.Offsetof(msghdr{}.iov)-16]
var _ = [1]struct{}{}[unsafe.Sizeof(mmsghdr{})-64]
