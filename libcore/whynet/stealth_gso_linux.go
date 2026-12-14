//go:build linux

package whynet

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

func rewriteGSOSegment(oob, scratch []byte, addBytes int) (uint16, []byte) {
	if len(oob) == 0 {
		return 0, oob
	}
	var out []byte
	if len(oob) <= len(scratch) {
		out = scratch[:len(oob)]
	} else {
		out = make([]byte, len(oob))
	}
	copy(out, oob)

	off := 0
	for off+unix.SizeofCmsghdr <= len(out) {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&out[off]))
		cmsgLen := int(h.Len)
		if cmsgLen < unix.SizeofCmsghdr || off+cmsgLen > len(out) {
			break
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_SEGMENT {
			dataOff := off + unix.CmsgSpace(0)
			if dataOff+2 <= off+cmsgLen {
				orig := binary.NativeEndian.Uint16(out[dataOff : dataOff+2])
				if orig > 0 {
					binary.NativeEndian.PutUint16(out[dataOff:dataOff+2], orig+uint16(addBytes))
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
	return 0, oob
}
