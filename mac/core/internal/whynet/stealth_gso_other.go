//go:build !linux

package whynet

func rewriteGSOSegment(oob, _ []byte, _ int) (uint16, []byte) {
	return 0, oob
}
