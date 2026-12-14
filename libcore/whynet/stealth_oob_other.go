//go:build !linux

package whynet

import "net"

func wrapStealthOOB(s *StealthPacketConn, _ net.PacketConn) net.PacketConn {
	return s
}
