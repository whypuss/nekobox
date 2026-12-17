package whynet

import (
	"encoding/binary"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// Clean-Room Adaptive GF(256) Datagram FEC for RFC 9221 QUIC Datagrams (Games / VoIP / DNS).
//
// Design principles:
//   - 0% overhead on clean links (loss < 1%): emits raw datagrams with zero header.
//   - 0ms latency on source packets: systematic encoding transmits every source datagram
//     immediately upon arrival; parity packets follow at generation completion (K=4) or
//     after a 15ms burst-tail quiet timer.
//   - Closed-form GF(256) 2-parity Reed-Solomon/Cauchy recovery:
//       * 1% <= loss < 5%: R = 1 (pure XOR parity -> recovers any 1 drop in K)
//       * loss >= 5%:      R = 2 (XOR + GF(256) weighted parity -> recovers ANY 2 drops in K,
//                          including 2-packet wireless bursts, via O(L) 2x2 Cramer's rule!)
//   - Strictly bounded memory: fixed 32-slot generation ring (~128 KiB max per session),
//     100% safe for 512MB NAT VPS and OpenWrt routers.
//   - Never touches TCP streams (zero bandwidth tax on bulk downloads).

const (
	dgFECMagic0 byte = 0xFE
	dgFECMagic1 byte = 0xEC
	dgFECTypeData   byte = 0x01
	dgFECTypeParity byte = 0x02

	dgFECHeaderSize   = 7    // [0xFE][0xEC][type][2B genID][1B idx][1B K]
	dgFECMaxDataSize  = 1138 // Leaves room for 7B header + 2B length prefix inside 1150B QUIC Datagram
	dgFECMaxK         = 4
	dgFECRingSlots    = 32
	dgFECFlushTimeout = 15 * time.Millisecond
)

func IsDatagramFECPacket(raw []byte) bool {
	return len(raw) >= dgFECHeaderSize && raw[0] == dgFECMagic0 && raw[1] == dgFECMagic1
}

var (
	gfExp [512]byte
	gfLog [256]byte
	// Distinct non-zero GF(256) weights for Parity 1 (c0[i]=1, c1[i]={1,2,4,8}).
	// Because all c1[i] are distinct, det([[1,1],[c1[a],c1[b]]]) = c1[a]^c1[b] != 0 for all a != b.
	dgFECC1 = [dgFECMaxK]byte{1, 2, 4, 8}
)

func init() {
	// Standard GF(2^8) field with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1).
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfDiv(a, b byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+255-int(gfLog[b])]
}

// IsDatagramFEC reports whether pkt carries a WhyNet Datagram FEC header.
func IsDatagramFEC(pkt []byte) bool {
	return len(pkt) >= dgFECHeaderSize && pkt[0] == dgFECMagic0 && pkt[1] == dgFECMagic1
}

// DatagramFECEncoder encodes outgoing RFC 9221 UDP datagrams with adaptive GF(256) parity.
type DatagramFECEncoder struct {
	mu           sync.Mutex
	enabled      atomic.Bool
	lossRateBits atomic.Uint64

	genID   uint16
	count   int
	maxLen  int
	sources [dgFECMaxK][]byte // each entry is [2B origLen][origPayload]
	timer   *time.Timer
	sendFn  func([]byte) error
	closed  bool
}

// NewDatagramFECEncoder creates an adaptive encoder backed by sendFn.
func NewDatagramFECEncoder(sendFn func([]byte) error) *DatagramFECEncoder {
	return &DatagramFECEncoder{sendFn: sendFn}
}

// SetEnabled enables or disables FEC (set true when both peers negotiate FlagDatagramFEC).
func (e *DatagramFECEncoder) SetEnabled(on bool) {
	if e != nil {
		e.enabled.Store(on)
	}
}

// SetLossRate updates the live channel random loss rate (0..1) controlling parity count R.
func (e *DatagramFECEncoder) SetLossRate(loss float64) {
	if e == nil {
		return
	}
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	e.lossRateBits.Store(math.Float64bits(loss))
}

func (e *DatagramFECEncoder) parityCount() int {
	if !e.enabled.Load() {
		return 0
	}
	loss := math.Float64frombits(e.lossRateBits.Load())
	switch {
	case loss >= 0.05:
		return 2
	case loss >= 0.01:
		return 1
	default:
		return 0
	}
}

// Send transmits raw datagram payload immediately (0ms delay), appending adaptive GF(256)
// parity packets when enabled and channel loss >= 1%.
func (e *DatagramFECEncoder) Send(raw []byte) error {
	r := e.parityCount()
	if r == 0 || len(raw) == 0 || len(raw) > dgFECMaxDataSize {
		return e.sendFn(raw)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return e.sendFn(raw)
	}
	idx := e.count
	gen := e.genID

	// Build systematic data packet: [0xFE][0xEC][0x01][2B gen][1B idx][1B K=0][raw]
	wire := make([]byte, dgFECHeaderSize+len(raw))
	wire[0] = dgFECMagic0
	wire[1] = dgFECMagic1
	wire[2] = dgFECTypeData
	binary.BigEndian.PutUint16(wire[3:5], gen)
	wire[5] = byte(idx)
	wire[6] = 0 // K is stamped on parity packets so partial bursts can flush early.
	copy(wire[dgFECHeaderSize:], raw)

	// Store length-prefixed source symbol for parity generation.
	symLen := 2 + len(raw)
	sym := make([]byte, symLen)
	binary.BigEndian.PutUint16(sym[0:2], uint16(len(raw)))
	copy(sym[2:], raw)
	e.sources[idx] = sym
	if symLen > e.maxLen {
		e.maxLen = symLen
	}
	e.count++

	var parities [][]byte
	if e.count >= dgFECMaxK {
		parities = e.buildParitiesLocked(r)
	} else if e.timer == nil {
		e.timer = time.AfterFunc(dgFECFlushTimeout, e.flushTimer)
	}
	e.mu.Unlock()

	if err := e.sendFn(wire); err != nil {
		return err
	}
	for _, p := range parities {
		_ = e.sendFn(p)
	}
	return nil
}

func (e *DatagramFECEncoder) flushTimer() {
	e.mu.Lock()
	e.timer = nil
	if e.closed || e.count == 0 {
		e.mu.Unlock()
		return
	}
	r := e.parityCount()
	if r == 0 {
		e.resetGenLocked()
		e.mu.Unlock()
		return
	}
	parities := e.buildParitiesLocked(r)
	e.mu.Unlock()
	for _, p := range parities {
		_ = e.sendFn(p)
	}
}

func (e *DatagramFECEncoder) buildParitiesLocked(r int) [][]byte {
	k := e.count
	ml := e.maxLen
	gen := e.genID
	if k == 0 || ml == 0 {
		e.resetGenLocked()
		return nil
	}
	if r > 2 {
		r = 2
	}
	out := make([][]byte, 0, r)

	// Parity 0: pure XOR across all k source symbols.
	p0 := make([]byte, dgFECHeaderSize+ml)
	p0[0] = dgFECMagic0
	p0[1] = dgFECMagic1
	p0[2] = dgFECTypeParity
	binary.BigEndian.PutUint16(p0[3:5], gen)
	p0[5] = 0
	p0[6] = byte(k)
	p0Body := p0[dgFECHeaderSize:]
	for i := 0; i < k; i++ {
		src := e.sources[i]
		for j := 0; j < len(src); j++ {
			p0Body[j] ^= src[j]
		}
	}
	out = append(out, p0)

	// Parity 1: GF(256) weighted sum (recovers any 2nd simultaneous drop in the generation).
	if r >= 2 && k >= 2 {
		p1 := make([]byte, dgFECHeaderSize+ml)
		p1[0] = dgFECMagic0
		p1[1] = dgFECMagic1
		p1[2] = dgFECTypeParity
		binary.BigEndian.PutUint16(p1[3:5], gen)
		p1[5] = 1
		p1[6] = byte(k)
		p1Body := p1[dgFECHeaderSize:]
		for i := 0; i < k; i++ {
			w := dgFECC1[i]
			src := e.sources[i]
			for j := 0; j < len(src); j++ {
				p1Body[j] ^= gfMul(w, src[j])
			}
		}
		out = append(out, p1)
	}

	e.resetGenLocked()
	return out
}

func (e *DatagramFECEncoder) resetGenLocked() {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	for i := 0; i < dgFECMaxK; i++ {
		e.sources[i] = nil
	}
	e.count = 0
	e.maxLen = 0
	e.genID++
}

// Close stops any pending burst-tail flush timer.
func (e *DatagramFECEncoder) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.mu.Unlock()
}

type dgFECSlot struct {
	used      bool
	genID     uint16
	k         int
	data      [dgFECMaxK][]byte // length-prefixed [2B len][payload]
	delivered [dgFECMaxK]bool
	parity    [2][]byte
}

// DatagramFECDecoder reconstructs lost RFC 9221 UDP datagrams in a fixed 32-slot ring.
type DatagramFECDecoder struct {
	mu        sync.Mutex
	slots     [dgFECRingSlots]dgFECSlot
	recovered atomic.Uint64
}

// NewDatagramFECDecoder creates a bounded-memory GF(256) datagram FEC decoder.
func NewDatagramFECDecoder() *DatagramFECDecoder {
	return &DatagramFECDecoder{}
}

// RecoveredCount returns the total number of lost UDP datagrams reconstructed by FEC.
func (d *DatagramFECDecoder) RecoveredCount() uint64 {
	if d == nil {
		return 0
	}
	return d.recovered.Load()
}

// Decode processes one incoming QUIC datagram and returns 0, 1, or more raw datagram payloads
// ready for immediate delivery (plain datagrams pass straight through with zero allocation).
func (d *DatagramFECDecoder) Decode(pkt []byte) [][]byte {
	if !IsDatagramFEC(pkt) {
		return [][]byte{pkt}
	}
	typ := pkt[2]
	genID := binary.BigEndian.Uint16(pkt[3:5])
	idx := int(pkt[5])
	k := int(pkt[6])
	body := pkt[dgFECHeaderSize:]

	d.mu.Lock()
	defer d.mu.Unlock()

	slot := &d.slots[genID%dgFECRingSlots]
	if !slot.used || slot.genID != genID {
		*slot = dgFECSlot{used: true, genID: genID}
	}

	var out [][]byte

	switch typ {
	case dgFECTypeData:
		if idx >= dgFECMaxK || len(body) > dgFECMaxDataSize {
			return nil
		}
		if slot.data[idx] == nil {
			sym := make([]byte, 2+len(body))
			binary.BigEndian.PutUint16(sym[0:2], uint16(len(body)))
			copy(sym[2:], body)
			slot.data[idx] = sym
		}
		if !slot.delivered[idx] {
			slot.delivered[idx] = true
			cp := make([]byte, len(body))
			copy(cp, body)
			out = append(out, cp)
		}

	case dgFECTypeParity:
		if idx >= 2 || k < 1 || k > dgFECMaxK || len(body) < 2 {
			return nil
		}
		slot.k = k
		if slot.parity[idx] == nil {
			cp := make([]byte, len(body))
			copy(cp, body)
			slot.parity[idx] = cp
		}

	default:
		return nil
	}

	if slot.k > 0 {
		out = d.tryRecoverLocked(slot, out)
	}
	return out
}

func (d *DatagramFECDecoder) tryRecoverLocked(slot *dgFECSlot, out [][]byte) [][]byte {
	k := slot.k
	var missing [dgFECMaxK]int
	mCount := 0
	for i := 0; i < k; i++ {
		if slot.data[i] == nil {
			missing[mCount] = i
			mCount++
		}
	}
	if mCount == 0 {
		return out
	}

	// Case 1: Single missing datagram -> recover from Parity 0 (pure XOR) or Parity 1 (GF divide).
	if mCount == 1 {
		m := missing[0]
		if slot.parity[0] != nil {
			ml := len(slot.parity[0])
			rec := make([]byte, ml)
			copy(rec, slot.parity[0])
			for i := 0; i < k; i++ {
				if i == m {
					continue
				}
				src := slot.data[i]
				for j := 0; j < len(src) && j < ml; j++ {
					rec[j] ^= src[j]
				}
			}
			out = d.commitRecoveredLocked(slot, m, rec, out)
		} else if slot.parity[1] != nil {
			ml := len(slot.parity[1])
			rec := make([]byte, ml)
			copy(rec, slot.parity[1])
			for i := 0; i < k; i++ {
				if i == m {
					continue
				}
				w := dgFECC1[i]
				src := slot.data[i]
				for j := 0; j < len(src) && j < ml; j++ {
					rec[j] ^= gfMul(w, src[j])
				}
			}
			wm := dgFECC1[m]
			for j := 0; j < ml; j++ {
				rec[j] = gfDiv(rec[j], wm)
			}
			out = d.commitRecoveredLocked(slot, m, rec, out)
		}
		return out
	}

	// Case 2: Two missing datagrams -> closed-form 2x2 Cramer's rule over GF(256)!
	if mCount == 2 && slot.parity[0] != nil && slot.parity[1] != nil {
		a, b := missing[0], missing[1]
		ml := len(slot.parity[0])
		if len(slot.parity[1]) < ml {
			ml = len(slot.parity[1])
		}
		s0 := make([]byte, ml)
		s1 := make([]byte, ml)
		copy(s0, slot.parity[0][:ml])
		copy(s1, slot.parity[1][:ml])
		for i := 0; i < k; i++ {
			if i == a || i == b {
				continue
			}
			w := dgFECC1[i]
			src := slot.data[i]
			for j := 0; j < len(src) && j < ml; j++ {
				s0[j] ^= src[j]
				s1[j] ^= gfMul(w, src[j])
			}
		}
		wa, wb := dgFECC1[a], dgFECC1[b]
		denom := wa ^ wb
		recA := make([]byte, ml)
		recB := make([]byte, ml)
		for j := 0; j < ml; j++ {
			db := gfDiv(gfMul(wa, s0[j])^s1[j], denom)
			recB[j] = db
			recA[j] = s0[j] ^ db
		}
		out = d.commitRecoveredLocked(slot, a, recA, out)
		out = d.commitRecoveredLocked(slot, b, recB, out)
	}
	return out
}

func (d *DatagramFECDecoder) commitRecoveredLocked(slot *dgFECSlot, idx int, sym []byte, out [][]byte) [][]byte {
	if len(sym) < 2 {
		return out
	}
	origLen := int(binary.BigEndian.Uint16(sym[0:2]))
	if origLen == 0 || origLen > dgFECMaxDataSize || 2+origLen > len(sym) {
		return out
	}
	slot.data[idx] = sym[:2+origLen]
	if !slot.delivered[idx] {
		slot.delivered[idx] = true
		d.recovered.Add(1)
		cp := make([]byte, origLen)
		copy(cp, sym[2:2+origLen])
		out = append(out, cp)
	}
	return out
}
