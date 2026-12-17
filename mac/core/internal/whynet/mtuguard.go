package whynet

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
)

// Clean-Room Passive-Triggered Size-Blackhole Self-Healing (WhyNet v3.7.0).
//
// Design principles ("take only the best, leave the bloat behind"):
//   - ZERO startup size-sweep bursts on healthy links (zero DPI scanner fingerprint, 0ms delay).
//   - Activates ONLY when passively triggered:
//       1) Dial-time: ECMP 29B probe succeeded (server UDP is reachable), YET 1320B QUIC Initial
//          dial failed (classic ISP size drop-window or sub-1350B PPPoE/tunnel MTU).
//       2) Runtime: sustained catastrophic loss (>=60%) while small packets (<=400B) still flow.
//   - Fires at most 3-4 encrypted, uniform-entropy StealthCtrlSizeReq packets at stepped wire sizes
//     (e.g. 1220B, 1020B, 720B); server echoes at the exact same wire size so both uplink & downlink
//     drop-windows are tested in 1 RTT.
//   - Once a safe ceiling (safeWire < 1350B) is found, caches it in DefaultMTUPathCache (30 min TTL),
//     notifies the server via StealthCtrlMTUHint, and StealthPacketConn transparently splits any
//     oversized packet (even mandatory 1200B QUIC Initial!) into 2 authenticated sub-MTU chunks
//     (StealthCtrlFrag) reassembled in O(1) inside a bounded 32-slot ring.

const (
	// StealthCtrlSizeReq probes whether an exact outer UDP wire size passes both directions:
	// [0x00][0x05][8B nonce][2B targetWireSize][uniform-entropy pad...]
	StealthCtrlSizeReq byte = 0x05
	// StealthCtrlSizeReply echoes StealthCtrlSizeReq at the exact same wire size:
	// [0x00][0x06][8B nonce][2B echoedWireSize][uniform-entropy pad...]
	StealthCtrlSizeReply byte = 0x06
	// StealthCtrlFrag carries one fragment of an oversized packet on blackholed links:
	// [0x00][0x07][2B fragID][1B partIdx][1B totalParts][chunk...]
	StealthCtrlFrag byte = 0x07
	// StealthCtrlMTUHint tells the server the peer's discovered max safe outer wire size:
	// [0x00][0x08][2B maxSafeWireSize]
	StealthCtrlMTUHint byte = 0x08

	stealthSizeCtrlHeader = 16 // [0x00][0x05/0x06][8B nonce][2B wireSize][4B authBucket]
	stealthFragHeaderSize = 6  // [0x00][0x07][2B fragID][1B partIdx][1B totalParts]
	stealthMTUHintSize    = 8  // [0x00][0x08][2B maxSafeWireSize][4B authBucket]

	MinSafeWireSize      = 512
	fragRingSlots        = 32
	fragMaxParts         = 8
	fragMaxReassembled   = 2048
	fragSlotTTL          = 2 * time.Second
	mtuCacheTTL          = 30 * time.Minute
	mtuCacheMaxEntries   = 256
	sizeProbeSpacing     = 15 * time.Millisecond
	sizeProbeMinWait     = 500 * time.Millisecond
	sizeProbeMaxWait     = 900 * time.Millisecond
	runtimeProbeCooldown = 30 * time.Second
)

// DialBlackholeSizeSteps are the 3 quiet stepped outer wire sizes probed ONLY when
// small ECMP UDP probes succeeded yet 1320B QUIC Initial timed out.
var DialBlackholeSizeSteps = []int{1220, 1020, 720}

// RuntimeBlackholeSizeSteps include 1350B first so a transient blip on a normal link
// proves 1350B still passes and keeps fragmentation disabled (0 overhead).
var RuntimeBlackholeSizeSteps = []int{1350, 1180, 980, 720}

type sizeProbeEcho struct {
	nonce    uint64
	wireSize int
}

type mtuCacheEntry struct {
	safeWire int
	expires  time.Time
}

// MTUPathCache caches discovered safe outer UDP wire ceilings per server endpoint
// so reconnects bypass size blackholes in 0ms without re-probing.
type MTUPathCache struct {
	mu      sync.Mutex
	entries map[string]mtuCacheEntry
}

// DefaultMTUPathCache is the process-wide bounded MTU/blackhole path cache.
var DefaultMTUPathCache = &MTUPathCache{
	entries: make(map[string]mtuCacheEntry, 16),
}

func (c *MTUPathCache) Lookup(key string) (int, bool) {
	if c == nil || key == "" {
		return 0, false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		return 0, false
	}
	if now.After(ent.expires) {
		delete(c.entries, key)
		return 0, false
	}
	return ent.safeWire, true
}

func (c *MTUPathCache) Store(key string, safeWire int) {
	if c == nil || key == "" {
		return
	}
	if safeWire < MinSafeWireSize || safeWire >= MaxStealthUDPPacketSize {
		c.Delete(key)
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= mtuCacheMaxEntries {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= mtuCacheMaxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = mtuCacheEntry{
		safeWire: safeWire,
		expires:  now.Add(mtuCacheTTL),
	}
}

func (c *MTUPathCache) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// fillUniformNoise fills dst with fast uniform-entropy bytes derived from nonce
// so passive-triggered size probes are indistinguishable from encrypted QUIC payloads.
func fillUniformNoise(dst []byte, nonce uint64) {
	var in [12]byte
	binary.BigEndian.PutUint64(in[0:8], nonce)
	off := 0
	var blk uint32
	for off < len(dst) {
		binary.BigEndian.PutUint32(in[8:12], blk)
		blk++
		sum := blake2b.Sum256(in[:])
		off += copy(dst[off:], sum[:])
	}
}

// buildSizeCtrlPacket constructs a StealthCtrlSizeReq or StealthCtrlSizeReply whose
// outer encoded wire size (19B stealth header + inner payload) equals targetWireSize.
func buildSizeCtrlPacket(subType byte, nonce uint64, targetWireSize int) []byte {
	if targetWireSize < StealthUDPHeaderSize+stealthSizeCtrlHeader {
		targetWireSize = StealthUDPHeaderSize + stealthSizeCtrlHeader
	}
	if targetWireSize > MaxStealthUDPPacketSize {
		targetWireSize = MaxStealthUDPPacketSize
	}
	innerLen := targetWireSize - StealthUDPHeaderSize
	pkt := make([]byte, innerLen)
	pkt[0] = StealthCtrlPrefix
	pkt[1] = subType
	binary.BigEndian.PutUint64(pkt[2:10], nonce)
	binary.BigEndian.PutUint16(pkt[10:12], uint16(targetWireSize))
	binary.BigEndian.PutUint32(pkt[12:16], uint32(CurrentAuthBucket(time.Now())))
	if innerLen > stealthSizeCtrlHeader {
		fillUniformNoise(pkt[stealthSizeCtrlHeader:], nonce^uint64(targetWireSize)<<32^uint64(subType))
	}
	return pkt
}

type fragSlot struct {
	used       bool
	fragID     uint16
	peerKey    string
	totalParts int
	gotParts   int
	totalBytes int
	created    time.Time
	parts      [fragMaxParts][]byte
}

// fragReassembler reassembles StealthCtrlFrag packets inside a fixed 32-slot ring (~64 KiB max).
type fragReassembler struct {
	mu    sync.Mutex
	slots [fragRingSlots]fragSlot
}

func newFragReassembler() *fragReassembler {
	return &fragReassembler{}
}

func (f *fragReassembler) Feed(peerKey string, pkt []byte, now time.Time) ([]byte, bool) {
	if len(pkt) <= stealthFragHeaderSize || pkt[0] != StealthCtrlPrefix || pkt[1] != StealthCtrlFrag {
		return nil, false
	}
	fragID := binary.BigEndian.Uint16(pkt[2:4])
	partIdx := int(pkt[4])
	totalParts := int(pkt[5])
	if totalParts < 2 || totalParts > fragMaxParts || partIdx < 0 || partIdx >= totalParts {
		return nil, false
	}
	chunk := pkt[stealthFragHeaderSize:]
	if len(chunk) == 0 || len(chunk) > fragMaxReassembled {
		return nil, false
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	slot := &f.slots[int(fragID)%fragRingSlots]
	if !slot.used || slot.fragID != fragID || slot.peerKey != peerKey || now.Sub(slot.created) > fragSlotTTL {
		*slot = fragSlot{
			used:       true,
			fragID:     fragID,
			peerKey:    peerKey,
			totalParts: totalParts,
			created:    now,
		}
	}
	if slot.totalParts != totalParts {
		return nil, false
	}
	if slot.parts[partIdx] == nil {
		if slot.totalBytes+len(chunk) > fragMaxReassembled {
			*slot = fragSlot{}
			return nil, false
		}
		cp := make([]byte, len(chunk))
		copy(cp, chunk)
		slot.parts[partIdx] = cp
		slot.gotParts++
		slot.totalBytes += len(chunk)
	}
	if slot.gotParts < slot.totalParts {
		return nil, false
	}

	out := make([]byte, 0, slot.totalBytes)
	for i := 0; i < slot.totalParts; i++ {
		out = append(out, slot.parts[i]...)
	}
	*slot = fragSlot{}
	return out, true
}

type stealthCoreAccessor interface {
	stealthCore() *StealthPacketConn
}

func unwrapStealthCore(pc net.PacketConn) *StealthPacketConn {
	if pc == nil {
		return nil
	}
	if s, ok := pc.(*StealthPacketConn); ok {
		return s
	}
	if acc, ok := pc.(stealthCoreAccessor); ok {
		return acc.stealthCore()
	}
	return nil
}

// ProbeSafeWireSize probes the given stepped outer UDP wire sizes using authenticated,
// uniform-entropy StealthCtrlSizeReq packets and returns the LARGEST passing wire size.
//
// Set pumpReads=true before quic.Dial (when no reader is active on pc) and pumpReads=false
// during an active QUIC session (when quic-go is already pumping ReadFrom/ReadBatch).
func ProbeSafeWireSize(
	ctx context.Context,
	pc net.PacketConn,
	raddr net.Addr,
	steps []int,
	ecmpRTT time.Duration,
	pumpReads bool,
) (int, bool) {
	s := unwrapStealthCore(pc)
	if s == nil || len(steps) == 0 || raddr == nil {
		return 0, false
	}

	wait := 4 * ecmpRTT
	if wait < sizeProbeMinWait {
		wait = sizeProbeMinWait
	}
	if wait > sizeProbeMaxWait {
		wait = sizeProbeMaxWait
	}
	probeCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	// Drain any stale replies from an earlier probe.
	for {
		select {
		case <-s.sizeProbeCh:
		default:
			goto drained
		}
	}
drained:

	expected := make(map[uint64]int, len(steps))
	baseNonce := uint64(time.Now().UnixNano()) & 0x00FFFFFFFFFFFFFF

	// Optional read pump for dial-time probing (when quic-go is not yet running).
	var pumpWG sync.WaitGroup
	if pumpReads {
		dl, ok := probeCtx.Deadline()
		if !ok {
			dl = time.Now().Add(wait)
		}
		_ = pc.SetReadDeadline(dl)
		pumpWG.Add(1)
		go func() {
			defer pumpWG.Done()
			buf := make([]byte, MaxStealthUDPPacketSize+64)
			for probeCtx.Err() == nil {
				_, _, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
			}
		}()
	}

	// Send stepped probes (each bypasses fragmentation so we test the REAL outer wire size).
	for i, sz := range steps {
		if i > 0 {
			t := time.NewTimer(sizeProbeSpacing)
			select {
			case <-probeCtx.Done():
				t.Stop()
				goto collect
			case <-t.C:
			}
		}
		if sz < MinSafeWireSize || sz > MaxStealthUDPPacketSize {
			continue
		}
		nonce := (uint64(i+1) << 56) | (baseNonce ^ uint64(sz)*0x9E3779B97F4A7C15)
		expected[nonce] = sz
		req := buildSizeCtrlPacket(StealthCtrlSizeReq, nonce, sz)
		_ = s.writeRawStealthNoFrag(req, raddr)
	}

collect:
	bestWire := 0
	gotCount := 0
	largestStep := 0
	for _, sz := range steps {
		if sz > largestStep {
			largestStep = sz
		}
	}

	for gotCount < len(expected) {
		select {
		case <-probeCtx.Done():
			goto done
		case rep := <-s.sizeProbeCh:
			wantSz, ok := expected[rep.nonce]
			if !ok {
				continue
			}
			delete(expected, rep.nonce)
			gotCount++
			if rep.wireSize == wantSz && wantSz > bestWire {
				bestWire = wantSz
				// If the largest tested size already passed, short-circuit immediately!
				if bestWire == largestStep {
					goto done
				}
			}
		}
	}

done:
	cancel()
	if pumpReads {
		_ = pc.SetReadDeadline(time.Now())
		pumpWG.Wait()
		_ = pc.SetReadDeadline(time.Time{})
	}
	return bestWire, bestWire > 0
}

// SendMTUHint notifies the remote StealthPacketConn of the discovered max safe outer wire size
// (sent twice for loss resilience so server->client downlink also avoids the drop-window).
func SendMTUHint(pc net.PacketConn, raddr net.Addr, safeWire int) {
	s := unwrapStealthCore(pc)
	if s == nil || raddr == nil {
		return
	}
	if safeWire != 0 && (safeWire < MinSafeWireSize || safeWire >= MaxStealthUDPPacketSize) {
		return
	}
	var hint [stealthMTUHintSize]byte
	hint[0] = StealthCtrlPrefix
	hint[1] = StealthCtrlMTUHint
	binary.BigEndian.PutUint16(hint[2:4], uint16(safeWire))
	binary.BigEndian.PutUint32(hint[4:8], uint32(CurrentAuthBucket(time.Now())))
	_ = s.writeRawStealthNoFrag(hint[:], raddr)
	_ = s.writeRawStealthNoFrag(hint[:], raddr)
}
