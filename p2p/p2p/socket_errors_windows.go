package p2p

import "golang.org/x/sys/windows"

// Go's syscall.E* values on Windows differ from native Winsock errors.
const (
	socketDenied             = windows.WSAEACCES
	socketNetworkUnreachable = windows.WSAENETUNREACH
	socketHostUnreachable    = windows.WSAEHOSTUNREACH
	socketAddressUnavailable = windows.WSAEADDRNOTAVAIL
	socketFamilyUnsupported  = windows.WSAEAFNOSUPPORT
	socketRefused            = windows.WSAECONNREFUSED
)
