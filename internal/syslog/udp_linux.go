//go:build linux

package syslog

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// A burst of logs, such as the log storm when a switch reboots, arrives faster than one datagram per system
// call can be read and handed on, and the system then discards what does not fit in the socket's receive
// buffer. On Linux the reader takes up to udpBatch datagrams per call (recvmmsg) and only copies them; another
// goroutine splits and queues them in the order they arrived.
const (
	udpBatch = 64
	udpHeld  = 64 // batches that may wait for the goroutine that queues them
	udpMax   = 64 * 1024

	msgWaitForOne = 0x10000 // MSG_WAITFORONE: wait for the first datagram, then take those already waiting
	afInet        = 2
	afInet6       = 10
)

// The structures recvmmsg reads and writes, laid out as the kernel expects them (see mmsghdr_linux_*.go).
type msghdr struct {
	name       *byte
	namelen    uint32
	iov        *syscall.Iovec
	iovlen     uintptr
	control    *byte
	controllen uintptr
	flags      int32
}

type mmsghdr struct {
	hdr msghdr
	len uint32
}

type datagram struct {
	b   []byte
	src string
}

type batch struct {
	d  []datagram
	at time.Time
}

// serveUDPBatch reads a Linux UDP socket in batches. It reports false, having read nothing, when pc is not
// such a socket, and the caller reads it one datagram at a time.
func serveUDPBatch(pc net.PacketConn, p *Pipeline) bool {
	u, ok := pc.(*net.UDPConn)
	if !ok {
		return false
	}
	rc, err := u.SyscallConn()
	if err != nil {
		return false
	}
	r := &batchReader{msgs: make([]mmsghdr, udpBatch), names: make([]syscall.RawSockaddrAny, udpBatch), bufs: make([][]byte, udpBatch), iovs: make([]syscall.Iovec, udpBatch)}
	for i := range r.bufs {
		r.bufs[i] = make([]byte, udpMax)
		r.iovs[i] = syscall.Iovec{Base: &r.bufs[i][0], Len: udpMax}
		r.msgs[i].hdr.iov = &r.iovs[i]
		r.msgs[i].hdr.iovlen = 1
		r.msgs[i].hdr.name = (*byte)(unsafe.Pointer(&r.names[i]))
		r.msgs[i].hdr.namelen = uint32(unsafe.Sizeof(r.names[i]))
	}
	held := make(chan batch, udpHeld)
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		for b := range held {
			for _, d := range b.d {
				p.datagram(d.b, d.src, b.at)
			}
		}
	}()
	var trouble backoff
	for {
		n, err := r.read(rc)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}
			trouble.wait("Syslog UDP reception", err)
			continue
		}
		trouble.reset()
		b := batch{d: make([]datagram, 0, n), at: time.Now()}
		for i := range n {
			size := int(r.msgs[i].len)
			b.d = append(b.d, datagram{b: append([]byte(nil), r.bufs[i][:size]...), src: sourceOf(&r.names[i], r.msgs[i].hdr.namelen)})
			r.msgs[i].hdr.namelen = uint32(unsafe.Sizeof(r.names[i]))
		}
		held <- b
	}
	close(held)
	done.Wait()
	runtime.KeepAlive(r)
	return true
}

type batchReader struct {
	msgs  []mmsghdr
	names []syscall.RawSockaddrAny
	bufs  [][]byte
	iovs  []syscall.Iovec
}

// read waits for datagrams and takes those that are waiting, up to udpBatch.
func (r *batchReader) read(rc syscall.RawConn) (int, error) {
	var n int
	var errno syscall.Errno
	err := rc.Read(func(fd uintptr) bool {
		got, _, e := syscall.Syscall6(syscall.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.msgs[0])), uintptr(len(r.msgs)), msgWaitForOne, 0, 0)
		n, errno = int(got), e
		return e != syscall.EAGAIN && e != syscall.EWOULDBLOCK
	})
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, &net.OpError{Op: "read", Net: "udp", Err: errno}
	}
	return n, nil
}

// sourceOf names the sender as hostOf does for the address ReadFrom returns.
func sourceOf(rsa *syscall.RawSockaddrAny, n uint32) string {
	family := (*syscall.RawSockaddr)(unsafe.Pointer(rsa)).Family
	switch family {
	case afInet:
		if n < syscall.SizeofSockaddrInet4 {
			break
		}
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
		return netip.AddrFrom4(sa.Addr).String()
	case afInet6:
		if n < syscall.SizeofSockaddrInet6 {
			break
		}
		sa := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
		a := netip.AddrFrom16(sa.Addr)
		if sa.Scope_id != 0 {
			if iface, err := net.InterfaceByIndex(int(sa.Scope_id)); err == nil {
				a = a.WithZone(iface.Name)
			}
		}
		return a.String()
	}
	return ""
}
