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

	StealthCtrlPrefix    byte = 0x00
	StealthCtrlECMPReq   byte = 0x01
	StealthCtrlECMPReply byte = 0x02

	TailDupMaxPayload    = 380
	TailDupLossThreshold = 0.03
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

// StealthPacketConn wraps a net.PacketConn with WhyNet v2 QUIC-1RTT header masking,
// full Long-Header Initial masking + length randomization, and fast 8-byte per-packet MAC.
type StealthPacketConn struct {
	net.PacketConn
	key          [32]byte
	bootPrefix   [4]byte
	bootMask     [8]byte
	saltSeq      atomic.Uint32
	lossRateBits atomic.Uint64
	tailDupSent  atomic.Uint64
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
}

func SetStealthLossRate(pc net.PacketConn, loss float64) {
	if setter, ok := pc.(interface{ SetLossRate(float64) }); ok {
		setter.SetLossRate(loss)
	}
}

func NewStealthPacketConn(base net.PacketConn, token string) net.PacketConn {
	s := &StealthPacketConn{
		PacketConn: base,
		key:        blake2b.Sum256([]byte("whynet-v3-udp:" + token)),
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

func (s *StealthPacketConn) encodePacket(dst, p []byte, allowPad bool) int {
	salt := s.nextSalt()
	isLongHeader := (p[0] & 0x80) != 0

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
	copy(out[9:17], ks0[24:32])
	encLen := uint16(len(p)) ^ binary.BigEndian.Uint16(ks0[0:2])
	binary.BigEndian.PutUint16(out[17:19], encLen)

	dstPayload := out[StealthUDPHeaderSize : StealthUDPHeaderSize+len(p)]
	copy(dstPayload, p)

	if isLongHeader {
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
		padDst := out[StealthUDPHeaderSize+len(p):]
		poff := 0
		for poff < len(padDst) {
			ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
			blk++
			copied := copy(padDst[poff:], ks[:])
			poff += copied
		}
	} else {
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
	if subtle.ConstantTimeCompare(gotTag, ks0[24:32]) != 1 {
		return 0, false
	}
	origLen := int(encLen ^ binary.BigEndian.Uint16(ks0[0:2]))
	if origLen <= 0 || StealthUDPHeaderSize+origLen > n {
		return 0, false
	}
	firstByte := raw[StealthUDPHeaderSize] ^ ks0[2]
	isLongHeader := (firstByte & 0x80) != 0

	copy(raw[:origLen], raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
	if isLongHeader {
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

func (s *StealthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 65000 {
		return 0, fmt.Errorf("whynet stealth udp packet too large: %d", len(p))
	}
	need := StealthUDPHeaderSize + len(p) + 64
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := s.encodePacket(dst, p, true)
	_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
	if err == nil && len(p) <= TailDupMaxPayload && p[0] != StealthCtrlPrefix {
		if math.Float64frombits(s.lossRateBits.Load()) >= TailDupLossThreshold {
			totalLen2 := s.encodePacket(dst, p, true)
			_, _ = s.PacketConn.WriteTo(dst[:totalLen2], addr)
			s.tailDupSent.Add(1)
		}
	}
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(p) >= MaxStealthUDPPacketSize+64 {
		for {
			n, addr, err := s.PacketConn.ReadFrom(p)
			if err != nil {
				return 0, addr, err
			}
			if origLen, ok := s.decodePacketInPlace(p[:n]); ok {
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
			if origLen > len(p) {
				origLen = len(p)
			}
			copy(p[:origLen], raw[:origLen])
			return origLen, addr, nil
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
