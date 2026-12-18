//go:build !linux

package transport

import "syscall"

// applyBindAddressNoPort is a Linux-only feature; on other platforms it's a
// no-op and bind() picks the local port as usual.
func applyBindAddressNoPort(_ syscall.RawConn) {}
