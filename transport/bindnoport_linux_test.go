package transport

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

type dialControl = func(network, address string, c syscall.RawConn) error

// localAddrControls returns the Dialer.Control callbacks this package wires
// for a dialer binding to localAddr, keyed by the function that builds them.
func localAddrControls(localAddr string) map[string]dialControl {
	d := &net.Dialer{}
	ApplyLocalAddrControl(d, localAddr)
	return map[string]dialControl{
		"ApplyLocalAddrControl": d.Control,
		"BuildDialControl":      BuildDialControl(nil, localAddr),
	}
}

// loopbackFamilies lists the loopback addresses the tests bind to.
var loopbackFamilies = []struct {
	network string
	addr    string
}{
	{network: "tcp4", addr: "127.0.0.1"},
	{network: "tcp6", addr: "::1"},
}

// bindPort binds a new TCP socket to addr with port 0 after running ctrl on
// it, and returns the port the socket holds once bind() returns. It skips the
// test if the address family is unavailable.
func bindPort(t *testing.T, network, addr string, ctrl dialControl) int {
	t.Helper()
	ip := netip.MustParseAddr(addr)
	var family int
	var sa syscall.Sockaddr
	if ip.Is4() {
		family, sa = syscall.AF_INET, &syscall.SockaddrInet4{Addr: ip.As4()}
	} else {
		family, sa = syscall.AF_INET6, &syscall.SockaddrInet6{Addr: ip.As16()}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		t.Skipf("socket(%s): %v", network, err)
	}
	f := os.NewFile(uintptr(fd), network)
	defer f.Close()
	if ctrl != nil {
		rc, err := f.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		if err := ctrl(network, "", rc); err != nil {
			t.Fatalf("control: %v", err)
		}
	}
	if err := syscall.Bind(fd, sa); err != nil {
		// Only a host without this loopback address is a reason to skip;
		// any other failure may come from the control under test.
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skipf("bind %s: %v", addr, err)
		}
		t.Fatalf("bind %s: %v", addr, err)
	}
	got, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("getsockname: %v", err)
	}
	switch got := got.(type) {
	case *syscall.SockaddrInet4:
		return got.Port
	case *syscall.SockaddrInet6:
		return got.Port
	}
	t.Fatalf("getsockname returned %T", got)
	return 0
}

// With a local address set, bind() must fix only the address and leave the
// port to connect(), so that it never searches the ephemeral range for a port
// that no socket on that address holds. The plain socket shows that bind()
// does pick a port when the option is absent.
func TestLocalAddrControl_BindLeavesPortToConnect(t *testing.T) {
	for _, fam := range loopbackFamilies {
		t.Run(fam.network+"/plain", func(t *testing.T) {
			if port := bindPort(t, fam.network, fam.addr, nil); port == 0 {
				t.Errorf("plain bind(%s) left port 0, want a port picked by bind()", net.JoinHostPort(fam.addr, "0"))
			}
		})
		for name, ctrl := range localAddrControls(fam.addr) {
			t.Run(fam.network+"/"+name, func(t *testing.T) {
				if port := bindPort(t, fam.network, fam.addr, ctrl); port != 0 {
					t.Errorf("bind(%s) after %s picked port %d, want 0", net.JoinHostPort(fam.addr, "0"), name, port)
				}
			})
		}
	}
}

// A dialer with a local address must still connect from that address, from
// the port connect() picked, with the option set on the socket.
func TestLocalAddrControl_DialFromLocalAddr(t *testing.T) {
	for _, fam := range loopbackFamilies {
		for name, ctrl := range localAddrControls(fam.addr) {
			t.Run(fam.network+"/"+name, func(t *testing.T) {
				ln, err := net.Listen(fam.network, net.JoinHostPort(fam.addr, "0"))
				if err != nil {
					t.Skipf("listen %s: %v", fam.addr, err)
				}
				defer ln.Close()

				d := &net.Dialer{
					LocalAddr: &net.TCPAddr{IP: net.ParseIP(fam.addr)},
					Control:   ctrl,
				}
				conn, err := d.DialContext(t.Context(), fam.network, ln.Addr().String())
				if err != nil {
					t.Fatalf("dial from %s: %v", fam.addr, err)
				}
				defer conn.Close()
				peer, err := ln.Accept()
				if err != nil {
					t.Fatalf("accept: %v", err)
				}
				defer peer.Close()

				local := conn.LocalAddr().(*net.TCPAddr)
				if !local.IP.Equal(net.ParseIP(fam.addr)) {
					t.Errorf("local address %v, want %s", local.IP, fam.addr)
				}
				if local.Port == 0 {
					t.Error("local port 0 after connect, want the port connect() picked")
				}
				if remote := peer.RemoteAddr().(*net.TCPAddr); remote.Port != local.Port {
					t.Errorf("listener saw port %d, dialer has %d", remote.Port, local.Port)
				}

				rc, err := conn.(*net.TCPConn).SyscallConn()
				if err != nil {
					t.Fatalf("SyscallConn: %v", err)
				}
				var got int
				var sockErr error
				if err := rc.Control(func(fd uintptr) {
					got, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort)
				}); err != nil {
					t.Fatalf("Control: %v", err)
				}
				if sockErr != nil {
					t.Fatalf("getsockopt(IP_BIND_ADDRESS_NO_PORT): %v", sockErr)
				}
				if got != 1 {
					t.Errorf("IP_BIND_ADDRESS_NO_PORT = %d on the dialed socket, want 1", got)
				}
			})
		}
	}
}
