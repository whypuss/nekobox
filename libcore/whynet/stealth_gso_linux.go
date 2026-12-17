//go:build linux

package whynet

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rewriteGSOSegment inspects oob for a Linux/Android SOL_UDP / UDP_SEGMENT cmsg.
// If found with gsoSize > 0, it writes ONLY a clean standalone SOL_UDP / UDP_SEGMENT
// cmsg into scratch with segment size incremented by addBytes (StealthUDPHeaderSize),
// stripping any IP_PKTINFO / IPV6_PKTINFO control messages so dual-stack [::]:port
// sockets never fail with EINVAL/EAFNOSUPPORT. Returns (origGsoSize, gsoOnlyOOB).
func rewriteGSOSegment(oob, scratch []byte, addBytes int) (uint16, []byte) {
	if len(oob) == 0 {
		return 0, nil
	}
	off := 0
	for off+unix.SizeofCmsghdr <= len(oob) {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		cmsgLen := int(h.Len)
		if cmsgLen < unix.SizeofCmsghdr || off+cmsgLen > len(oob) {
			break
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_SEGMENT {
			dataOff := off + unix.CmsgSpace(0)
			if dataOff+2 <= off+cmsgLen {
				orig := binary.NativeEndian.Uint16(oob[dataOff : dataOff+2])
				if orig > 0 {
					need := unix.CmsgSpace(2)
					var out []byte
					if need <= len(scratch) {
						out = scratch[:need]
						clear(out)
					} else {
						out = make([]byte, need)
					}
					oh := (*unix.Cmsghdr)(unsafe.Pointer(&out[0]))
					oh.Level = unix.SOL_UDP
					oh.Type = unix.UDP_SEGMENT
					oh.SetLen(unix.CmsgLen(2))
					binary.NativeEndian.PutUint16(out[unix.CmsgSpace(0):unix.CmsgSpace(0)+2], orig+uint16(addBytes))
					return orig, out
				}
			}
		}
		step := unix.CmsgSpace(cmsgLen - unix.CmsgSpace(0))
		if step <= 0 {
			break
		}
		off += step
	}
	return 0, nil
}
