package whynet

import (
	"encoding/binary"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// Clean-Room Extreme-Loss Adaptive QUIC Packet FEC (WhyNet v3.7.0).
//
// Design principles ("take only the best, leave the bloat behind"):
//   - 0% overhead on clean & moderate links (loss < 10%): completely dormant, zero extra bytes,
//     zero FEC headers, zero mutex locks, and lazy memory allocation (0 bytes RAM until woken).
//   - Driven strictly by WhyBBRv3.5's non-congestion random-loss estimator (ObservedRandomLoss),
//     so carrier policer / queue-overflow drops NEVER trigger blind FEC flooding.
//   - Hysteresis prevents flapping around the boundary:
//       * Wakes up when random loss >= 10% (PktFECActivateLoss)
//       * Sleeps again when random loss < 6% (PktFECDeactivateLoss)
//       * 10% <= loss < 15% (or active 6%..15%): K = 5, R = 1 (pure XOR, 20% overhead)
//       * loss >= 15% (PktFECHighLoss):          K = 4, R = 2 (GF(256) 2-parity, recovers ANY 2 drops in 4!)
//   - Fits strictly inside MaxStealthUDPPacketSize (1350B):
//       * 6B FEC header + 1320B QUIC packet + 19B Stealth header = 1345B <= 1350B
//       * 6B FEC header + 2B len + 1320B parity + 19B Stealth header = 1347B <= 1350B
//   - ZERO reordering delay: every arriving source QUIC packet is delivered to quic-go in 0ms;
//     reconstructed missing packets are injected immediately (~1-2ms instead of waiting 160ms RTT!).
//   - Strictly bounded memory: fixed 32-slot decoder ring (~215 KiB max per active peer).

const (
	// StealthCtrlFECData wraps a 1-RTT QUIC packet in a 6-byte systematic FEC header:
	// [0x00][0x03][2B genID][1B idx][1B k=0][rawQUICPacket]
	StealthCtrlFECData byte = 0x03
	// StealthCtrlFECParity carries a GF(256) FEC parity packet:
	// [0x00][0x04][2B genID][1B pIdx][1B k][paritySymbol([2B len][rawQUICPacket])]
	StealthCtrlFECParity byte = 0x04

	pktFECHeaderSize   = 6
	pktFECMaxDataSize  = 1320
	pktFECMaxK         = 5
	pktFECRingSlots    = 32
	pktFECFlushTimeout = 8 * time.Millisecond

	PktFECActivateLoss   = 0.10
	PktFECDeactivateLoss = 0.06
	PktFECHighLoss       = 0.15
)

// Distinct non-zero GF(256) weights for Parity 1 across up to K=5 source packets.
// Since all weights are distinct, det([[1,1],[c1[a],c1[b]]]) = c1[a]^c1[b] != 0 for all a != b.
var pktFECC1 = [pktFECMaxK]byte{1, 2, 4, 8, 16}

// PacketFECEncoder encodes outgoing 1-RTT QUIC packets with adaptive GF(256) parity
// ONLY when random channel loss crosses PktFECActivateLoss (10%).
type PacketFECEncoder struct {
	mu           sync.Mutex
	enabled      atomic.Bool
	active       atomic.Bool
	lossRateBits atomic.Uint64

	genID   uint16
	count   int
	maxLen  int
	sources [pktFECMaxK][]byte // each entry is [2B origLen][origPayload]
	timer   *time.Timer
	flushFn func([][]byte)
	closed  bool

	paritySent atomic.Uint64
}

// NewPacketFECEncoder creates a lazy adaptive QUIC packet FEC encoder.
// flushFn is invoked asynchronously if a partial burst goes quiet for 8ms.
func NewPacketFECEncoder(flushFn func([][]byte)) *PacketFECEncoder {
	return &PacketFECEncoder{flushFn: flushFn}
}

// SetEnabled enables or disables Packet FEC (set true only when peers negotiate FlagPacketFEC).
func (e *PacketFECEncoder) SetEnabled(on bool) {
	if e == nil {
		return
	}
	e.enabled.Store(on)
	if !on {
		e.active.Store(false)
	}
}

// IsActive reports whether Packet FEC is currently encoding outgoing 1-RTT packets.
func (e *PacketFECEncoder) IsActive() bool {
	return e != nil && e.enabled.Load() && e.active.Load()
}

// UpdateLoss updates the observed non-congestion random loss (0..1) and applies hysteresis.
func (e *PacketFECEncoder) UpdateLoss(loss float64) bool {
	if e == nil {
		return false
	}
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	e.lossRateBits.Store(math.Float64bits(loss))
	if !e.enabled.Load() {
		e.active.Store(false)
		return false
	}
	if e.active.Load() {
		if loss < PktFECDeactivateLoss {
			e.active.Store(false)
			e.mu.Lock()
			e.resetGenLocked()
			e.mu.Unlock()
			return false
		}
		return true
	}
	if loss >= PktFECActivateLoss {
		e.active.Store(true)
		return true
	}
	return false
}

// ParitySent returns total parity packets generated (telemetry & tests).
func (e *PacketFECEncoder) ParitySent() uint64 {
	if e == nil {
		return 0
	}
	return e.paritySent.Load()
}

func (e *PacketFECEncoder) params() (kTarget, r int) {
	if !e.enabled.Load() || !e.active.Load() {
		return 0, 0
	}
	loss := math.Float64frombits(e.lossRateBits.Load())
	if loss >= PktFECHighLoss {
		return 4, 2
	}
	return 5, 1
}

// Encode wraps a 1-RTT QUIC packet when extreme-loss FEC is active.
// Returns (nil, nil) when dormant (<10% loss) or packet exceeds pktFECMaxDataSize.
func (e *PacketFECEncoder) Encode(raw []byte) (dataWire []byte, parities [][]byte) {
	if e == nil || len(raw) == 0 || len(raw) > pktFECMaxDataSize {
		return nil, nil
	}
	kTarget, r := e.params()
	if r == 0 {
		return nil, nil
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, nil
	}
	idx := e.count
	gen := e.genID

	dataWire = make([]byte, pktFECHeaderSize+len(raw))
	dataWire[0] = StealthCtrlPrefix
	dataWire[1] = StealthCtrlFECData
	binary.BigEndian.PutUint16(dataWire[2:4], gen)
	dataWire[4] = byte(idx)
	dataWire[5] = 0
	copy(dataWire[pktFECHeaderSize:], raw)

	symLen := 2 + len(raw)
	sym := make([]byte, symLen)
	binary.BigEndian.PutUint16(sym[0:2], uint16(len(raw)))
	copy(sym[2:], raw)
	e.sources[idx] = sym
	if symLen > e.maxLen {
		e.maxLen = symLen
	}
	e.count++

	if e.count >= kTarget || e.count >= pktFECMaxK {
		parities = e.buildParitiesLocked(r)
	} else if e.timer == nil && e.flushFn != nil {
		e.timer = time.AfterFunc(pktFECFlushTimeout, e.onFlushTimer)
	}
	e.mu.Unlock()
	return dataWire, parities
}

func (e *PacketFECEncoder) onFlushTimer() {
	e.mu.Lock()
	e.timer = nil
	if e.closed || e.count == 0 {
		e.mu.Unlock()
		return
	}
	_, r := e.params()
	if r == 0 {
		e.resetGenLocked()
		e.mu.Unlock()
		return
	}
	parities := e.buildParitiesLocked(r)
	fn := e.flushFn
	e.mu.Unlock()

	if fn != nil && len(parities) > 0 {
		fn(parities)
	}
}

func (e *PacketFECEncoder) buildParitiesLocked(r int) [][]byte {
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
	p0 := make([]byte, pktFECHeaderSize+ml)
	p0[0] = StealthCtrlPrefix
	p0[1] = StealthCtrlFECParity
	binary.BigEndian.PutUint16(p0[2:4], gen)
	p0[4] = 0
	p0[5] = byte(k)
	p0Body := p0[pktFECHeaderSize:]
	for i := 0; i < k; i++ {
		src := e.sources[i]
		for j := 0; j < len(src); j++ {
			p0Body[j] ^= src[j]
		}
	}
	out = append(out, p0)

	// Parity 1: GF(256) weighted sum (recovers any 2nd simultaneous drop in the generation).
	if r >= 2 && k >= 2 {
		p1 := make([]byte, pktFECHeaderSize+ml)
		p1[0] = StealthCtrlPrefix
		p1[1] = StealthCtrlFECParity
		binary.BigEndian.PutUint16(p1[2:4], gen)
		p1[4] = 1
		p1[5] = byte(k)
		p1Body := p1[pktFECHeaderSize:]
		for i := 0; i < k; i++ {
			w := pktFECC1[i]
			src := e.sources[i]
			for j := 0; j < len(src); j++ {
				p1Body[j] ^= gfMul(w, src[j])
			}
		}
		out = append(out, p1)
	}

	e.paritySent.Add(uint64(len(out)))
	e.resetGenLocked()
	return out
}

func (e *PacketFECEncoder) resetGenLocked() {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	for i := 0; i < pktFECMaxK; i++ {
		e.sources[i] = nil
	}
	e.count = 0
	e.maxLen = 0
	e.genID++
}

// Close stops any pending burst-tail flush timer.
func (e *PacketFECEncoder) Close() {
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

type pktFECSlot struct {
	used      bool
	genID     uint16
	k         int
	data      [pktFECMaxK][]byte // length-prefixed [2B len][rawQUICPacket]
	delivered [pktFECMaxK]bool
	parity    [2][]byte
}

// PacketFECDecoder reconstructs lost 1-RTT QUIC packets with 0ms reordering delay
// inside a strictly bounded 32-slot ring (~215 KiB max).
type PacketFECDecoder struct {
	mu        sync.Mutex
	slots     [pktFECRingSlots]pktFECSlot
	recovered atomic.Uint64
}

func NewPacketFECDecoder() *PacketFECDecoder {
	return &PacketFECDecoder{}
}

// RecoveredCount returns the total number of lost QUIC packets reconstructed by FEC.
func (d *PacketFECDecoder) RecoveredCount() uint64 {
	if d == nil {
		return 0
	}
	return d.recovered.Load()
}

// Decode processes a StealthCtrlFECData (0x03) or StealthCtrlFECParity (0x04) packet.
// On Data packets, immediate is returned with 0ms latency (nil if duplicate already recovered).
// Any lost packets reconstructed by this arrival are returned in recovered.
func (d *PacketFECDecoder) Decode(pkt []byte) (immediate []byte, recovered [][]byte) {
	if len(pkt) < pktFECHeaderSize || pkt[0] != StealthCtrlPrefix {
		return nil, nil
	}
	pktType := pkt[1]
	genID := binary.BigEndian.Uint16(pkt[2:4])
	idx := int(pkt[4])
	k := int(pkt[5])
	body := pkt[pktFECHeaderSize:]

	d.mu.Lock()
	defer d.mu.Unlock()

	slot := &d.slots[genID%pktFECRingSlots]
	if !slot.used || slot.genID != genID {
		*slot = pktFECSlot{used: true, genID: genID}
	}

	switch pktType {
	case StealthCtrlFECData:
		if idx < 0 || idx >= pktFECMaxK || len(body) == 0 || len(body) > pktFECMaxDataSize {
			return nil, nil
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
			immediate = cp
		}
	case StealthCtrlFECParity:
		if idx < 0 || idx > 1 || k < 1 || k > pktFECMaxK || len(body) < 2 || len(body) > pktFECMaxDataSize+2 {
			return nil, nil
		}
		slot.k = k
		if slot.parity[idx] == nil {
			cp := make([]byte, len(body))
			copy(cp, body)
			slot.parity[idx] = cp
		}
	default:
		return nil, nil
	}

	if slot.k > 0 {
		recovered = d.tryRecoverLocked(slot)
	}
	return immediate, recovered
}

func (d *PacketFECDecoder) tryRecoverLocked(slot *pktFECSlot) [][]byte {
	k := slot.k
	if k < 1 || k > pktFECMaxK {
		return nil
	}
	var missing [pktFECMaxK]int
	mCount := 0
	for i := 0; i < k; i++ {
		if slot.data[i] == nil {
			missing[mCount] = i
			mCount++
		}
	}
	if mCount == 0 || mCount > 2 {
		return nil
	}

	extract := func(sym []byte) []byte {
		if len(sym) < 2 {
			return nil
		}
		origLen := int(binary.BigEndian.Uint16(sym[0:2]))
		if origLen <= 0 || origLen > pktFECMaxDataSize || 2+origLen > len(sym) {
			return nil
		}
		out := make([]byte, origLen)
		copy(out, sym[2:2+origLen])
		return out
	}

	// Case 1: Single missing packet (recoverable from Parity 0 XOR or Parity 1 GF(256)).
	if mCount == 1 {
		a := missing[0]
		if slot.parity[0] != nil {
			ml := len(slot.parity[0])
			rec := make([]byte, ml)
			copy(rec, slot.parity[0])
			for i := 0; i < k; i++ {
				if i == a {
					continue
				}
				src := slot.data[i]
				for j := 0; j < len(src) && j < ml; j++ {
					rec[j] ^= src[j]
				}
			}
			slot.data[a] = rec
			if !slot.delivered[a] {
				if raw := extract(rec); raw != nil {
					slot.delivered[a] = true
					d.recovered.Add(1)
					return [][]byte{raw}
				}
			}
			return nil
		}
		if slot.parity[1] != nil {
			ml := len(slot.parity[1])
			rec := make([]byte, ml)
			copy(rec, slot.parity[1])
			for i := 0; i < k; i++ {
				if i == a {
					continue
				}
				w := pktFECC1[i]
				src := slot.data[i]
				for j := 0; j < len(src) && j < ml; j++ {
					rec[j] ^= gfMul(w, src[j])
				}
			}
			wa := pktFECC1[a]
			for j := 0; j < ml; j++ {
				rec[j] = gfDiv(rec[j], wa)
			}
			slot.data[a] = rec
			if !slot.delivered[a] {
				if raw := extract(rec); raw != nil {
					slot.delivered[a] = true
					d.recovered.Add(1)
					return [][]byte{raw}
				}
			}
		}
		return nil
	}

	// Case 2: Two simultaneous missing packets (closed-form GF(256) 2x2 Cramer's rule).
	if slot.parity[0] == nil || slot.parity[1] == nil {
		return nil
	}
	a, b := missing[0], missing[1]
	ml := len(slot.parity[0])
	if len(slot.parity[1]) != ml {
		return nil
	}

	s0 := make([]byte, ml)
	s1 := make([]byte, ml)
	copy(s0, slot.parity[0])
	copy(s1, slot.parity[1])
	for i := 0; i < k; i++ {
		if i == a || i == b {
			continue
		}
		src := slot.data[i]
		w := pktFECC1[i]
		for j := 0; j < len(src) && j < ml; j++ {
			s0[j] ^= src[j]
			s1[j] ^= gfMul(w, src[j])
		}
	}

	ca := pktFECC1[a]
	cb := pktFECC1[b]
	det := ca ^ cb // guaranteed non-zero since all pktFECC1 entries are distinct

	recA := make([]byte, ml)
	recB := make([]byte, ml)
	for j := 0; j < ml; j++ {
		xb := gfDiv(s1[j]^gfMul(ca, s0[j]), det)
		xa := s0[j] ^ xb
		recA[j] = xa
		recB[j] = xb
	}

	slot.data[a] = recA
	slot.data[b] = recB

	var out [][]byte
	if !slot.delivered[a] {
		if raw := extract(recA); raw != nil {
			slot.delivered[a] = true
			d.recovered.Add(1)
			out = append(out, raw)
		}
	}
	if !slot.delivered[b] {
		if raw := extract(recB); raw != nil {
			slot.delivered[b] = true
			d.recovered.Add(1)
			out = append(out, raw)
		}
	}
	return out
}
