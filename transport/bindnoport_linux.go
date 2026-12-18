//go:build linux

package transport

import (
	"syscall"
)

// IP_BIND_ADDRESS_NO_PORT makes bind() fix only the local address and leave
// the local port to connect().
//
// A dialer with a local address and port 0 binds before it connects, and
// without this option the kernel picks the port inside bind(). bind() must
// skip every port held on that address, TIME-WAIT included, so a client that
// opens many short-lived connections from one source address and closes them
// first can fill the half of the ephemeral range that bind() draws from first,
// and every bind() then walks long runs of held ports. connect() only needs the 4-tuple to be unique and
// does not pay that cost.
//
// Not exported by Go's syscall package on Linux, but stable in the kernel
// since 4.2:
//
//	IP_BIND_ADDRESS_NO_PORT = 24 // include/uapi/linux/in.h
//
// It is an IPPROTO_IP option, and the kernel honours it on AF_INET6 sockets
// too. bind() ignores it when the local address carries a port.
const ipBindAddressNoPort = 24

// applyBindAddressNoPort sets IP_BIND_ADDRESS_NO_PORT on the raw socket.
// Failures are silently ignored: a kernel without the option picks the port
// in bind() as before, which is slower under load but not wrong.
func applyBindAddressNoPort(conn syscall.RawConn) {
	_ = conn.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort, 1)
	})
}
