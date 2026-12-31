//go:build !windows

package p2p

import "syscall"

const (
	socketDenied             = syscall.EACCES
	socketNetworkUnreachable = syscall.ENETUNREACH
	socketHostUnreachable    = syscall.EHOSTUNREACH
	socketAddressUnavailable = syscall.EADDRNOTAVAIL
	socketFamilyUnsupported  = syscall.EAFNOSUPPORT
	socketRefused            = syscall.ECONNREFUSED
)
