//go:build linux

package whynet

import (
	"net"
	"os"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const stealthReadBatchSize = 32

type batchUDPConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
}

// batchStealthPacketConn accelerates Linux/OpenWrt reads with internal recvmmsg batching
// without exposing SyscallConn() to quic-go v0.66+ (which would bypass stealth encryption).
type batchStealthPacketConn struct {
	*StealthPacketConn
	bc         *ipv4.PacketConn
	remoteAddr net.Addr

	readMu  sync.Mutex
	msgs    []ipv4.Message
	bufs    [stealthReadBatchSize][MaxOuterUDPPacketSize + 64]byte
	readPos int
	readCnt int
}

func wrapStealthOOB(s *StealthPacketConn, base net.PacketConn) net.PacketConn {
	u, ok := common.Cast[batchUDPConn](base)
	if !ok {
		return s
	}
	if rawConn, err := u.SyscallConn(); err == nil {
		_ = rawConn.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		})
	}
	if os.Getenv("WHYNET_OOB") == "0" {
		return s
	}
	var remoteAddr net.Addr
	if rc, ok := u.(interface{ RemoteAddr() net.Addr }); ok {
		remoteAddr = rc.RemoteAddr()
	}
	b := &batchStealthPacketConn{
		StealthPacketConn: s,
		bc:                ipv4.NewPacketConn(u),
		remoteAddr:        remoteAddr,
		msgs:              make([]ipv4.Message, stealthReadBatchSize),
	}
	for i := 0; i < stealthReadBatchSize; i++ {
		b.msgs[i].Buffers = [][]byte{b.bufs[i][:]}
	}
	return b
}

func (b *batchStealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if rec, ok := b.popRecovered(); ok {
		return copy(p, rec.data), rec.addr, nil
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	for {
		for b.readPos < b.readCnt {
			msg := &b.msgs[b.readPos]
			b.readPos++
			if msg.N <= 0 || msg.N > len(b.bufs[b.readPos-1]) {
				continue
			}
			addr := msg.Addr
			if addr == nil {
				addr = b.remoteAddr
			}
			raw := b.bufs[b.readPos-1][:msg.N]
			origLen, ok := b.decodePacketInPlace(raw)
			if !ok {
				continue
			}
			out, emit := b.processDecodedPacket(raw[:origLen], addr, 0)
			if !emit {
				continue
			}
			return copy(p, out), addr, nil
		}
		if rec, ok := b.popRecovered(); ok {
			return copy(p, rec.data), rec.addr, nil
		}
		for i := 0; i < stealthReadBatchSize; i++ {
			b.msgs[i].Buffers[0] = b.bufs[i][:]
			b.msgs[i].N = 0
			b.msgs[i].NN = 0
			b.msgs[i].Flags = 0
			b.msgs[i].Addr = nil
		}
		n, err := b.bc.ReadBatch(b.msgs, 0)
		b.readPos = 0
		b.readCnt = n
		if n == 0 {
			if err != nil {
				return 0, nil, err
			}
			continue
		}
	}
}
