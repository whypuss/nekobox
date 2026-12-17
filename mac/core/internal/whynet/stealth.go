package whynet

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing/common"
	"golang.org/x/crypto/blake2b"
)

const (
	StealthUDPHeaderSize    = 19
	MaxStealthUDPPacketSize = 1350
	MaxInnerQUICPacketSize  = 1432
	MaxOuterUDPPacketSize   = MaxInnerQUICPacketSize + StealthUDPHeaderSize // 1451B

	StealthCtrlPrefix    byte = 0x00
	StealthCtrlECMPReq   byte = 0x01
	StealthCtrlECMPReply byte = 0x02

	TailDupMaxPayload    = 380
	TailDupLossThreshold = 0.06
	tailDupMinIntervalNs = int64(3 * time.Millisecond)
)

func deriveTCPGateKey(token string) [32]byte {
	return sha256.Sum256([]byte("whynet-v2-tcp-gate:" + token))
}

func computeTCPGateTag(key []byte, nonce []byte, bucket int64) [16]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	mac.Write(b[:])
	sum := mac.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

// MakeStealthSessionID creates a 32-byte TLS 1.3 legacy_session_id indistinguishable
// from uniform random bytes while authenticating to the WhyNet v2 TCP Stealth Gate.
func MakeStealthSessionID(token string, now time.Time) ([32]byte, error) {
	var sid [32]byte
	if _, err := io.ReadFull(rand.Reader, sid[:16]); err != nil {
		return sid, err
	}
	key := deriveTCPGateKey(token)
	tag := computeTCPGateTag(key[:], sid[:16], CurrentAuthBucket(now))
	copy(sid[16:32], tag[:])
	return sid, nil
}

// DialWhyTLS performs a WhyTLS Chrome uTLS TLS 1.3 handshake over rawConn:
//   - Zero-SNI by default (omits SNI extension when sni is empty/IP/localhost)
//   - Embeds the hidden 32-byte anti-replay SessionID HMAC for the Ghost Gate
//   - ZERO custom ALPN strings ("h2", "http/1.1" only)
func DialWhyTLS(ctx context.Context, rawConn net.Conn, sni, token string, insecure bool, pinSHA256 string) (net.Conn, error) {
	cleanSNI := strings.TrimSpace(sni)
	if cleanSNI == "" || strings.EqualFold(cleanSNI, "localhost") || net.ParseIP(cleanSNI) != nil {
		cleanSNI = ""
	}
	cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pinSHA256), ":", ""))
	uCfg := &utls.Config{
		ServerName: cleanSNI,
		MinVersion: utls.VersionTLS13,
	}
	if cleanPin != "" {
		uCfg.InsecureSkipVerify = true
		uCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != cleanPin {
				return fmt.Errorf("whynet pinSHA256 mismatch: got %s, want %s", got, cleanPin)
			}
			return nil
		}
	} else if insecure || cleanSNI == "" {
		uCfg.InsecureSkipVerify = true
	}

	uconn := utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("whytls build state: %w", err)
	}
	sid, err := MakeStealthSessionID(token, time.Now())
	if err != nil {
		return nil, fmt.Errorf("whytls sid: %w", err)
	}
	uconn.HandshakeState.Hello.SessionId = sid[:]
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("whytls marshal hello: %w", err)
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uconn, nil
}

type WhyTLSPadProfile struct {
	StopFrames uint32
	MinPad     int
	MaxPad     int
	SplitFirst bool
	ChaffProb  int
}

func NewWhyTLSPadProfile(token string, sessionID [SessionIDSize]byte) WhyTLSPadProfile {
	h := sha256.New()
	h.Write([]byte("whytls-pad-curve:"))
	h.Write([]byte(token))
	h.Write([]byte(":"))
	h.Write(sessionID[:])
	seed := h.Sum(nil)

	minPad := 48 + int(seed[1]%80)
	maxPad := minPad + 160 + int(seed[2]%240)
	return WhyTLSPadProfile{
		StopFrames: uint32(6 + int(seed[0]%5)),
		MinPad:     minPad,
		MaxPad:     maxPad,
		SplitFirst: (seed[3] & 1) == 1,
		ChaffProb:  15 + int(seed[4]%26),
	}
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

var gsoBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

type recoveredPkt struct {
	data []byte
	addr net.Addr
}

const maxRecoveredQueue = 64

// StealthPacketConn wraps a net.PacketConn with WhyNet v3.7 QUIC-1RTT header masking,
// full Long-Header Initial masking + length randomization, fast 8-byte per-packet MAC,
// Extreme-Loss Adaptive QUIC Packet FEC (>=10% loss), and Passive Size-Blackhole Self-Healing.
type StealthPacketConn struct {
	net.PacketConn
	key          [32]byte
	bootPrefix   [4]byte
	bootMask     [8]byte
	saltSeq      atomic.Uint32
	fragSeq      atomic.Uint32
	lossRateBits atomic.Uint64
	maxSafeWire  atomic.Int32
	tailDupSent     atomic.Uint64
	lastTailDupNano atomic.Int64
	fragSent        atomic.Uint64

	pktFECEnabled atomic.Bool
	clientFECMu   sync.Mutex
	pktFECEnc     *PacketFECEncoder
	pktFECDec     *PacketFECDecoder
	clientRAddr   atomic.Value

	fragOnce       sync.Once
	frags          *fragReassembler
	recoveredCount atomic.Int32
	recoveredMu    sync.Mutex
	recoveredQ     []recoveredPkt

	sizeProbeCh         chan sizeProbeEcho
	smallRxCount        atomic.Uint64
	lastRuntimeProbeSec atomic.Int64
	runtimeProbing      atomic.Bool
}

func (s *StealthPacketConn) stealthCore() *StealthPacketConn {
	return s
}

func (s *StealthPacketConn) getFragReassembler() *fragReassembler {
	s.fragOnce.Do(func() {
		s.frags = newFragReassembler()
	})
	return s.frags
}

func (s *StealthPacketConn) Close() error {
	if s == nil {
		return nil
	}
	s.clientFECMu.Lock()
	if s.pktFECEnc != nil {
		s.pktFECEnc.Close()
	}
	s.clientFECMu.Unlock()
	return s.PacketConn.Close()
}

func (s *StealthPacketConn) SetLossRate(loss float64) {
	if s == nil {
		return
	}
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	s.lossRateBits.Store(math.Float64bits(loss))

	if s.pktFECEnabled.Load() {
		s.clientFECMu.Lock()
		if s.pktFECEnc == nil && loss >= PktFECActivateLoss {
			s.pktFECEnc = NewPacketFECEncoder(s.flushClientFECParities)
			s.pktFECEnc.SetEnabled(true)
		}
		enc := s.pktFECEnc
		s.clientFECMu.Unlock()
		if enc != nil {
			enc.UpdateLoss(loss)
		}
	}

	if loss >= 0.60 && s.maxSafeWire.Load() == 0 && s.smallRxCount.Load() >= 2 {
		s.maybeTriggerRuntimeBlackholeProbe()
	}
}

func (s *StealthPacketConn) maybeTriggerRuntimeBlackholeProbe() {
	raddrVal := s.clientRAddr.Load()
	raddr, ok := raddrVal.(net.Addr)
	if !ok || raddr == nil {
		return
	}
	nowSec := time.Now().Unix()
	last := s.lastRuntimeProbeSec.Load()
	if last != 0 && nowSec-last < int64(runtimeProbeCooldown.Seconds()) {
		return
	}
	if !s.runtimeProbing.CompareAndSwap(false, true) {
		return
	}
	s.lastRuntimeProbeSec.Store(nowSec)
	go func() {
		defer s.runtimeProbing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), sizeProbeMaxWait+200*time.Millisecond)
		defer cancel()
		best, ok := ProbeSafeWireSize(ctx, s, raddr, RuntimeBlackholeSizeSteps, 150*time.Millisecond, false)
		if ok && best >= MinSafeWireSize && best < MaxStealthUDPPacketSize {
			s.SetMaxSafeWireSize(best)
			DefaultMTUPathCache.Store(raddr.String(), best)
			SendMTUHint(s, raddr, best)
		}
	}()
}

func (s *StealthPacketConn) SetPacketFECEnabled(on bool) {
	if s == nil {
		return
	}
	s.pktFECEnabled.Store(on)
	if !on {
		s.clientFECMu.Lock()
		if s.pktFECEnc != nil {
			s.pktFECEnc.SetEnabled(false)
		}
		s.clientFECMu.Unlock()
		return
	}
	if loss := math.Float64frombits(s.lossRateBits.Load()); loss >= PktFECActivateLoss {
		s.SetLossRate(loss)
	}
}

func (s *StealthPacketConn) SetMaxSafeWireSize(safeWire int) {
	if s == nil {
		return
	}
	if safeWire <= 0 || safeWire >= MaxStealthUDPPacketSize {
		s.maxSafeWire.Store(0)
		return
	}
	if safeWire < MinSafeWireSize {
		safeWire = MinSafeWireSize
	}
	s.maxSafeWire.Store(int32(safeWire))
}

func (s *StealthPacketConn) PacketFECActive() bool {
	if s == nil {
		return false
	}
	s.clientFECMu.Lock()
	enc := s.pktFECEnc
	s.clientFECMu.Unlock()
	return enc != nil && enc.IsActive()
}

func SetStealthLossRate(pc net.PacketConn, loss float64) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetLossRate(loss)
	}
}

func SetStealthPacketFEC(pc net.PacketConn, enabled bool) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetPacketFECEnabled(enabled)
	}
}

func SetStealthMaxSafeWire(pc net.PacketConn, safeWire int) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetMaxSafeWireSize(safeWire)
	}
}

func (s *StealthPacketConn) flushClientFECParities(pars [][]byte) {
	raddrVal := s.clientRAddr.Load()
	raddr, ok := raddrVal.(net.Addr)
	if !ok || raddr == nil {
		return
	}
	for _, par := range pars {
		_ = s.writeEncodedOrFrag(par, raddr, false)
	}
}

func (s *StealthPacketConn) enqueueRecovered(data []byte, addr net.Addr) {
	s.recoveredMu.Lock()
	if len(s.recoveredQ) < maxRecoveredQueue {
		s.recoveredQ = append(s.recoveredQ, recoveredPkt{data: data, addr: addr})
		s.recoveredCount.Store(int32(len(s.recoveredQ)))
	}
	s.recoveredMu.Unlock()
}

func (s *StealthPacketConn) popRecovered() (recoveredPkt, bool) {
	if s.recoveredCount.Load() == 0 {
		return recoveredPkt{}, false
	}
	s.recoveredMu.Lock()
	if len(s.recoveredQ) == 0 {
		s.recoveredCount.Store(0)
		s.recoveredMu.Unlock()
		return recoveredPkt{}, false
	}
	pkt := s.recoveredQ[0]
	copy(s.recoveredQ, s.recoveredQ[1:])
	s.recoveredQ[len(s.recoveredQ)-1] = recoveredPkt{}
	s.recoveredQ = s.recoveredQ[:len(s.recoveredQ)-1]
	s.recoveredCount.Store(int32(len(s.recoveredQ)))
	s.recoveredMu.Unlock()
	return pkt, true
}

func (s *StealthPacketConn) shouldBypassGSO() bool {
	if s.maxSafeWire.Load() > 0 {
		return true
	}
	return s.pktFECEnabled.Load() && s.PacketFECActive()
}

func NewStealthPacketConn(base net.PacketConn, token string) net.PacketConn {
	s := &StealthPacketConn{
		PacketConn:  base,
		key:         blake2b.Sum256([]byte("whynet-v3-udp:" + token)),
		sizeProbeCh: make(chan sizeProbeEcho, 16),
	}
	_, _ = io.ReadFull(rand.Reader, s.bootPrefix[:])
	_, _ = io.ReadFull(rand.Reader, s.bootMask[:])
	return wrapStealthOOB(s, base)
}

func (s *StealthPacketConn) SetReadBuffer(bytes int) error {
	if c, ok := common.Cast[interface{ SetReadBuffer(int) error }](s.PacketConn); ok {
		return c.SetReadBuffer(bytes)
	}
	return nil
}

func (s *StealthPacketConn) SetWriteBuffer(bytes int) error {
	if c, ok := common.Cast[interface{ SetWriteBuffer(int) error }](s.PacketConn); ok {
		return c.SetWriteBuffer(bytes)
	}
	return nil
}

func (s *StealthPacketConn) nextSalt() [8]byte {
	var salt [8]byte
	copy(salt[0:4], s.bootPrefix[:])
	binary.BigEndian.PutUint32(salt[4:8], s.saltSeq.Add(1))
	for i := 0; i < 8; i++ {
		salt[i] ^= s.bootMask[i]
	}
	return salt
}

func (s *StealthPacketConn) keystreamBlock(hdrByte byte, salt [8]byte, totalLen int, blockIdx uint32) [32]byte {
	var in [32 + 8 + 1 + 2 + 4]byte
	copy(in[0:32], s.key[:])
	copy(in[32:40], salt[:])
	in[40] = hdrByte
	binary.BigEndian.PutUint16(in[41:43], uint16(totalLen))
	binary.BigEndian.PutUint32(in[43:47], blockIdx)
	return blake2b.Sum256(in[:])
}

func (s *StealthPacketConn) ctrlPayloadTag(hdrByte byte, salt [8]byte, totalLen int, encLen uint16, maskedPayload []byte) [8]byte {
	h, _ := blake2b.New256(s.key[:])
	var hdr [14]byte
	hdr[0] = 'C'
	hdr[1] = hdrByte
	copy(hdr[2:10], salt[:])
	binary.BigEndian.PutUint16(hdr[10:12], uint16(totalLen))
	binary.BigEndian.PutUint16(hdr[12:14], encLen)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(maskedPayload)
	var sum [32]byte
	h.Sum(sum[:0])
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

func (s *StealthPacketConn) encodePacket(dst, p []byte, allowPad bool) int {
	salt := s.nextSalt()
	isLongHeader := (p[0] & 0x80) != 0
	isCtrl := p[0] == StealthCtrlPrefix

	padLen := 0
	if isLongHeader && allowPad {
		maxPad := MaxStealthUDPPacketSize - StealthUDPHeaderSize - len(p)
		if maxPad > 64 {
			maxPad = 64
		}
		if maxPad >= 16 {
			padLen = 16 + int(salt[1])%(maxPad-15)
		} else if maxPad > 0 {
			padLen = maxPad
		}
	}

	totalLen := StealthUDPHeaderSize + len(p) + padLen
	out := dst[:totalLen]

	hdrByte := byte(0x40 | (salt[0] & 0x3F))
	out[0] = hdrByte
	copy(out[1:9], salt[:])

	ks0 := s.keystreamBlock(hdrByte, salt, totalLen, 0)
	encLen := uint16(len(p)) ^ binary.BigEndian.Uint16(ks0[0:2])
	binary.BigEndian.PutUint16(out[17:19], encLen)

	dstPayload := out[StealthUDPHeaderSize : StealthUDPHeaderSize+len(p)]
	copy(dstPayload, p)

	if isLongHeader || isCtrl {
		n := len(dstPayload)
		first := 22
		if first > n {
			first = n
		}
		for i := 0; i < first; i++ {
			dstPayload[i] ^= ks0[2+i]
		}
		off := first
		var blk uint32 = 1
		for off < n {
			ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
			blk++
			lim := off + 32
			if lim > n {
				lim = n
			}
			for i := off; i < lim; i++ {
				dstPayload[i] ^= ks[i-off]
			}
			off = lim
		}
		if isLongHeader {
			padDst := out[StealthUDPHeaderSize+len(p):]
			poff := 0
			for poff < len(padDst) {
				ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
				blk++
				copied := copy(padDst[poff:], ks[:])
				poff += copied
			}
			copy(out[9:17], ks0[24:32])
		} else {
			tag := s.ctrlPayloadTag(hdrByte, salt, totalLen, encLen, dstPayload)
			copy(out[9:17], tag[:])
		}
	} else {
		copy(out[9:17], ks0[24:32])
		lim := 22
		if lim > len(dstPayload) {
			lim = len(dstPayload)
		}
		for i := 0; i < lim; i++ {
			dstPayload[i] ^= ks0[2+i]
		}
	}
	return totalLen
}

func (s *StealthPacketConn) decodePacketInPlace(raw []byte) (int, bool) {
	n := len(raw)
	if n < StealthUDPHeaderSize+1 {
		return 0, false
	}
	hdrByte := raw[0]
	var salt [8]byte
	copy(salt[:], raw[1:9])
	gotTag := raw[9:17]
	encLen := binary.BigEndian.Uint16(raw[17:19])

	ks0 := s.keystreamBlock(hdrByte, salt, n, 0)
	origLen := int(encLen ^ binary.BigEndian.Uint16(ks0[0:2]))
	if origLen <= 0 || StealthUDPHeaderSize+origLen > n {
		return 0, false
	}
	firstByte := raw[StealthUDPHeaderSize] ^ ks0[2]
	isCtrl := firstByte == StealthCtrlPrefix
	isLongHeader := (firstByte & 0x80) != 0

	if isCtrl {
		expTag := s.ctrlPayloadTag(hdrByte, salt, n, encLen, raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
		if subtle.ConstantTimeCompare(gotTag, expTag[:]) != 1 {
			return 0, false
		}
	} else {
		if subtle.ConstantTimeCompare(gotTag, ks0[24:32]) != 1 {
			return 0, false
		}
	}

	copy(raw[:origLen], raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
	if isLongHeader || isCtrl {
		first := 22
		if first > origLen {
			first = origLen
		}
		for i := 0; i < first; i++ {
			raw[i] ^= ks0[2+i]
		}
		off := first
		var blk uint32 = 1
		for off < origLen {
			ks := s.keystreamBlock(hdrByte, salt, n, blk)
			blk++
			lim := off + 32
			if lim > origLen {
				lim = origLen
			}
			for i := off; i < lim; i++ {
				raw[i] ^= ks[i-off]
			}
			off = lim
		}
	} else {
		lim := 22
		if lim > origLen {
			lim = origLen
		}
		for i := 0; i < lim; i++ {
			raw[i] ^= ks0[2+i]
		}
	}
	return origLen, true
}

func (s *StealthPacketConn) writeRawStealthNoFrag(p []byte, addr net.Addr) error {
	need := StealthUDPHeaderSize + len(p)
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := s.encodePacket(dst, p, false)
	_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	return err
}

func (s *StealthPacketConn) writeEncodedOrFrag(p []byte, addr net.Addr, allowPad bool) error {
	safeWire := int(s.maxSafeWire.Load())
	if safeWire == 0 || StealthUDPHeaderSize+len(p) <= safeWire {
		need := StealthUDPHeaderSize + len(p) + 64
		var bufPtr *[]byte
		var dst []byte
		if need <= 2048 {
			bufPtr = udpBufPool.Get().(*[]byte)
			dst = *bufPtr
		} else {
			dst = make([]byte, need)
		}
		pad := allowPad && safeWire == 0
		totalLen := s.encodePacket(dst, p, pad)
		_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
		if bufPtr != nil {
			udpBufPool.Put(bufPtr)
		}
		return err
	}

	maxChunk := safeWire - StealthUDPHeaderSize - stealthFragHeaderSize
	if maxChunk < 256 {
		maxChunk = 256
	}
	totalParts := (len(p) + maxChunk - 1) / maxChunk
	if totalParts > fragMaxParts {
		return s.writeRawStealthNoFrag(p, addr)
	}
	fragID := uint16(s.fragSeq.Add(1))
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	dst := *bufPtr
	var fragBuf [MaxStealthUDPPacketSize]byte

	var firstErr error
	for idx := 0; idx < totalParts; idx++ {
		start := idx * maxChunk
		end := start + maxChunk
		if end > len(p) {
			end = len(p)
		}
		chunkLen := end - start
		fragBuf[0] = StealthCtrlPrefix
		fragBuf[1] = StealthCtrlFrag
		binary.BigEndian.PutUint16(fragBuf[2:4], fragID)
		fragBuf[4] = byte(idx)
		fragBuf[5] = byte(totalParts)
		copy(fragBuf[stealthFragHeaderSize:stealthFragHeaderSize+chunkLen], p[start:end])
		totalLen := s.encodePacket(dst, fragBuf[:stealthFragHeaderSize+chunkLen], false)
		if _, err := s.PacketConn.WriteTo(dst[:totalLen], addr); err != nil && firstErr == nil {
			firstErr = err
		} else {
			s.fragSent.Add(1)
		}
	}
	return firstErr
}

func (s *StealthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 65000 {
		return 0, fmt.Errorf("whynet stealth udp packet too large: %d", len(p))
	}
	if addr != nil && s.clientRAddr.Load() == nil {
		s.clientRAddr.Store(addr)
	}

	// DPLPMTUD safe ceiling guard: keep outer wire <= 1451B (fits quic-go's 1452B buffer & 1500B IPv6 MTU).
	if p[0] != StealthCtrlPrefix && len(p) > MaxInnerQUICPacketSize && s.maxSafeWire.Load() == 0 {
		return len(p), nil
	}

	isQUIC1RTT := (p[0]&0x80) == 0 && p[0] != StealthCtrlPrefix
	loss := math.Float64frombits(s.lossRateBits.Load())
	if isQUIC1RTT && len(p) <= pktFECMaxDataSize && s.pktFECEnabled.Load() && loss >= PktFECDeactivateLoss {
		s.clientFECMu.Lock()
		enc := s.pktFECEnc
		s.clientFECMu.Unlock()
		if enc != nil && enc.IsActive() {
			if dataWire, parities := enc.Encode(p); dataWire != nil {
				err := s.writeEncodedOrFrag(dataWire, addr, false)
				for _, par := range parities {
					_ = s.writeEncodedOrFrag(par, addr, false)
				}
				if err != nil {
					return 0, err
				}
				return len(p), nil
			}
		}
	}

	err := s.writeEncodedOrFrag(p, addr, p[0] != StealthCtrlPrefix)
	if err == nil && len(p) <= TailDupMaxPayload && p[0] != StealthCtrlPrefix && loss >= TailDupLossThreshold {
		nowNs := time.Now().UnixNano()
		prevNs := s.lastTailDupNano.Load()
		if nowNs-prevNs >= tailDupMinIntervalNs && s.lastTailDupNano.CompareAndSwap(prevNs, nowNs) {
			_ = s.writeEncodedOrFrag(p, addr, true)
			s.tailDupSent.Add(1)
		}
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *StealthPacketConn) getOrCreateFECDecoder() *PacketFECDecoder {
	s.clientFECMu.Lock()
	if s.pktFECDec == nil {
		s.pktFECDec = NewPacketFECDecoder()
	}
	dec := s.pktFECDec
	s.clientFECMu.Unlock()
	return dec
}

func (s *StealthPacketConn) processDecodedPacket(payload []byte, addr net.Addr, depth int) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if payload[0] != StealthCtrlPrefix {
		if len(payload) <= TailDupMaxPayload {
			s.smallRxCount.Add(1)
		}
		return payload, true
	}
	if len(payload) < 2 {
		return nil, false
	}
	switch payload[1] {
	case StealthCtrlECMPReply:
		return payload, true
	case StealthCtrlSizeReply:
		if len(payload) >= stealthSizeCtrlHeader {
			nonce := binary.BigEndian.Uint64(payload[2:10])
			echoedWire := int(binary.BigEndian.Uint16(payload[10:12]))
			select {
			case s.sizeProbeCh <- sizeProbeEcho{nonce: nonce, wireSize: echoedWire}:
			default:
			}
		}
		return nil, false
	case StealthCtrlFrag:
		if depth >= 1 {
			return nil, false
		}
		peerKey := ""
		if addr != nil {
			peerKey = addr.String()
		}
		full, complete := s.getFragReassembler().Feed(peerKey, payload, time.Now())
		if !complete {
			return nil, false
		}
		return s.processDecodedPacket(full, addr, depth+1)
	case StealthCtrlFECData, StealthCtrlFECParity:
		dec := s.getOrCreateFECDecoder()
		imm, recs := dec.Decode(payload)
		if imm != nil {
			for _, r := range recs {
				s.enqueueRecovered(r, addr)
			}
			return imm, true
		}
		if len(recs) > 0 {
			for i := 1; i < len(recs); i++ {
				s.enqueueRecovered(recs[i], addr)
			}
			return recs[0], true
		}
		return nil, false
	default:
		return nil, false
	}
}

func (s *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if rec, ok := s.popRecovered(); ok {
		return copy(p, rec.data), rec.addr, nil
	}
	if len(p) >= MaxOuterUDPPacketSize {
		for {
			n, addr, err := s.PacketConn.ReadFrom(p)
			if err != nil {
				return 0, addr, err
			}
			if origLen, ok := s.decodePacketInPlace(p[:n]); ok {
				out, emit := s.processDecodedPacket(p[:origLen], addr, 0)
				if !emit {
					continue
				}
				if len(out) > 0 && &out[0] != &p[0] {
					origLen = copy(p, out)
				} else {
					origLen = len(out)
				}
				return origLen, addr, nil
			}
		}
	}
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	raw := *bufPtr
	for {
		n, addr, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}
		if origLen, ok := s.decodePacketInPlace(raw[:n]); ok {
			out, emit := s.processDecodedPacket(raw[:origLen], addr, 0)
			if !emit {
				continue
			}
			return copy(p, out), addr, nil
		}
	}
}

func RandIntn(max int) int {
	if max <= 1 {
		return 0
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint16(b[:])) % max
}

func RandHex(numBytes int) string {
	if numBytes <= 0 {
		return ""
	}
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func WrapPaddedPayload(data []byte, padLen int) []byte {
	if padLen <= 0 {
		return data
	}
	if padLen > 4096 {
		padLen = 4096
	}
	out := make([]byte, 2+len(data)+padLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(padLen))
	copy(out[2:2+len(data)], data)
	_, _ = rand.Read(out[2+len(data):])
	return out
}

func UnwrapPaddedPayload(b []byte) ([]byte, error) {
	if len(b) < 2 {
		return nil, errors.New("padded payload too short")
	}
	padLen := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+padLen > len(b) {
		return nil, fmt.Errorf("invalid padLen %d for payload len %d", padLen, len(b))
	}
	return b[2 : len(b)-padLen], nil
}
