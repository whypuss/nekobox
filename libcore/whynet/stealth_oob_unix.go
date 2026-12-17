//go:build linux

package whynet

import (
	"net"
	"os"
	"syscall"

	"github.com/sagernet/sing/common"
	"golang.org/x/net/ipv4"
)

type oobUDPConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// oobStealthPacketConn unlocks Android/Linux kernel recvmmsg (ReadBatch) + UDP_SEGMENT GSO
// (WriteMsgUDP) for quic-go v0.52 (which routes WritePacket through WriteMsgUDP).
// Handles BOTH unconnected *net.UDPConn and sing-box's connected *net.UDPConn cleanly:
// when connected (RemoteAddr() != nil), passes addr=nil to WriteMsgUDP to avoid EISCONN
// ("use of WriteTo with pre-connected connection") and fills nil msg.Addr on ReadBatch!
type oobStealthPacketConn struct {
	*StealthPacketConn
	udp        oobUDPConn
	bc         *ipv4.PacketConn
	connected  bool
	remoteAddr *net.UDPAddr
}

func wrapStealthOOB(s *StealthPacketConn, base net.PacketConn) net.PacketConn {
	if os.Getenv("WHYNET_OOB") == "0" {
		return s
	}
	u, ok := common.Cast[oobUDPConn](base)
	if !ok {
		return s
	}
	var connected bool
	var remoteAddr *net.UDPAddr
	if rc, ok := u.(interface{ RemoteAddr() net.Addr }); ok {
		if ra := rc.RemoteAddr(); ra != nil {
			if ua, ok := ra.(*net.UDPAddr); ok {
				connected = true
				remoteAddr = ua
			}
		}
	}
	return &oobStealthPacketConn{
		StealthPacketConn: s,
		udp:               u,
		bc:                ipv4.NewPacketConn(u),
		connected:         connected,
		remoteAddr:        remoteAddr,
	}
}

func (o *oobStealthPacketConn) SyscallConn() (syscall.RawConn, error) {
	return o.udp.SyscallConn()
}

func (o *oobStealthPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if o.recoveredCount.Load() > 0 {
		valid := 0
		for valid < len(ms) {
			rec, ok := o.popRecovered()
			if !ok {
				break
			}
			if len(ms[valid].Buffers) == 0 {
				continue
			}
			n := copy(ms[valid].Buffers[0], rec.data)
			ms[valid].N = n
			ms[valid].NN = 0
			ms[valid].Flags = 0
			ms[valid].Addr = rec.addr
			valid++
		}
		if valid > 0 {
			return valid, nil
		}
	}
	for {
		n, err := o.bc.ReadBatch(ms, flags)
		if n == 0 || err != nil {
			return n, err
		}
		valid := 0
		for i := 0; i < n; i++ {
			if len(ms[i].Buffers) == 0 {
				continue
			}
			buf := ms[i].Buffers[0]
			if ms[i].N <= 0 || ms[i].N > len(buf) {
				continue
			}
			addr := ms[i].Addr
			if addr == nil && o.connected {
				addr = o.remoteAddr
			}
			origLen, ok := o.decodePacketInPlace(buf[:ms[i].N])
			if !ok {
				continue
			}
			out, emit := o.processDecodedPacket(buf[:origLen], addr, 0)
			if !emit {
				continue
			}
			outLen := len(out)
			if valid != i {
				outLen = copy(ms[valid].Buffers[0], out)
				ms[valid].N = outLen
				ms[valid].NN = 0 // Strip PKTINFO OOB for dual-stack & connected-socket safety
				ms[valid].Flags = ms[i].Flags
				ms[valid].Addr = addr
			} else {
				if outLen > 0 && &out[0] != &buf[0] {
					outLen = copy(buf, out)
				}
				ms[i].N = outLen
				ms[i].NN = 0
				ms[i].Addr = addr
			}
			valid++
		}
		if valid > 0 {
			return valid, nil
		}
	}
}

func (o *oobStealthPacketConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	if rec, ok := o.popRecovered(); ok {
		ua, _ := rec.addr.(*net.UDPAddr)
		if ua == nil && o.connected {
			ua = o.remoteAddr
		}
		return copy(b, rec.data), 0, 0, ua, nil
	}
	for {
		n, _, flags, addr, err := o.udp.ReadMsgUDP(b, oob)
		if err != nil {
			return 0, 0, 0, addr, err
		}
		if addr == nil && o.connected {
			addr = o.remoteAddr
		}
		if origLen, ok := o.decodePacketInPlace(b[:n]); ok {
			out, emit := o.processDecodedPacket(b[:origLen], addr, 0)
			if !emit {
				continue
			}
			outLen := len(out)
			if outLen > 0 && &out[0] != &b[0] {
				outLen = copy(b, out)
			}
			return outLen, 0, flags, addr, nil
		}
	}
}

func (o *oobStealthPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, nil
	}
	if addr != nil && o.clientRAddr.Load() == nil {
		o.clientRAddr.Store(addr)
	}
	var oobStack [128]byte
	gsoSize, newOOB := rewriteGSOSegment(oob, oobStack[:], StealthUDPHeaderSize)

	// DPLPMTUD safe ceiling guard for non-GSO single probe packets.
	if gsoSize == 0 && b[0] != StealthCtrlPrefix && len(b) > MaxInnerQUICPacketSize && o.maxSafeWire.Load() == 0 {
		return len(b), 0, nil
	}

	writeAddr := addr
	if o.connected {
		writeAddr = nil // Avoid EISCONN (ErrWriteToConnected) on sing-box connected *net.UDPConn!
	}

	if o.shouldBypassGSO() {
		if gsoSize > 0 {
			segSize := int(gsoSize)
			for off := 0; off < len(b); off += segSize {
				end := off + segSize
				if end > len(b) {
					end = len(b)
				}
				if _, err := o.StealthPacketConn.WriteTo(b[off:end], addr); err != nil {
					return 0, 0, err
				}
			}
			return len(b), 0, nil
		}
		n, err := o.StealthPacketConn.WriteTo(b, addr)
		return n, 0, err
	}

	if gsoSize > 0 {
		segSize := int(gsoSize)
		numSegs := (len(b) + segSize - 1) / segSize
		totalNeed := len(b) + numSegs*StealthUDPHeaderSize
		var gsoPtr *[]byte
		var gsoBuf []byte
		if totalNeed <= 65536 {
			gsoPtr = gsoBufPool.Get().(*[]byte)
			gsoBuf = *gsoPtr
		} else {
			gsoBuf = make([]byte, totalNeed)
		}
		wOff := 0
		for off := 0; off < len(b); off += segSize {
			end := off + segSize
			if end > len(b) {
				end = len(b)
			}
			wOff += o.encodePacket(gsoBuf[wOff:], b[off:end], false)
		}
		_, oobn, err := o.udp.WriteMsgUDP(gsoBuf[:wOff], newOOB, writeAddr)
		if gsoPtr != nil {
			gsoBufPool.Put(gsoPtr)
		}
		if err != nil {
			// Graceful fallback if an Android mobile driver rejects UDP_SEGMENT GSO!
			for off := 0; off < len(b); off += segSize {
				end := off + segSize
				if end > len(b) {
					end = len(b)
				}
				if _, werr := o.StealthPacketConn.WriteTo(b[off:end], addr); werr != nil {
					return 0, 0, werr
				}
			}
			return len(b), 0, nil
		}
		return len(b), oobn, nil
	}

	need := StealthUDPHeaderSize + len(b) + 64
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := o.encodePacket(dst, b, true)
	_, oobn, err := o.udp.WriteMsgUDP(dst[:totalLen], newOOB, writeAddr)
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	if err != nil {
		return 0, oobn, err
	}
	return len(b), oobn, nil
}
