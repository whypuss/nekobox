package whynet

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Version1 byte = 0x01
	Version2 byte = 0x02

	HeaderSize       = 15
	MaxPayloadSize   = 256 * 1024
	SessionIDSize    = 16
	AuthBucketSec    = 30
)

// Per-stream out-of-order reassembly budgets. These are byte-bounded (not just
// chunk-count bounded) so a single stream can never pin tens of megabytes on a
// memory-constrained phone or NAT router. Tuned at startup by SetReorderBudget.
var (
	MaxReorderWindow = 256
	MaxReorderBytes  = 1 << 20
	MaxReorderChunks = 256
)

// SetReorderBudget tunes the out-of-order reassembly limits from host memory.
func SetReorderBudget(maxBytes, maxChunks int) {
	if maxBytes > 0 {
		MaxReorderBytes = maxBytes
	}
	if maxChunks > 0 {
		MaxReorderChunks = maxChunks
		MaxReorderWindow = maxChunks
	}
}

const (
	TypeHello    byte = 0x01
	TypeHelloAck byte = 0x02
	TypeOpenTCP  byte = 0x03
	TypeOpenAck  byte = 0x04
	TypeData     byte = 0x05
	TypeFin      byte = 0x06
	TypeRst      byte = 0x07
	TypePing     byte = 0x08
	TypePong     byte = 0x09
	TypeUDPData       byte = 0x0A
	TypePad           byte = 0x0B
	TypeVisionOpenTCP byte = 0x12
)

const (
	FlagDup         byte = 0x01
	FlagHighPrio    byte = 0x02
	FlagEOF         byte = 0x04
	FlagPadded      byte = 0x08
	FlagDatagramFEC byte = 0x10
	FlagPacketFEC   byte = 0x20
)

const (
	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04
)

type Mode string

const (
	ModeHybrid Mode = "hybrid"
	ModeBond   Mode = "bond"
	ModeRace   Mode = "race"
	ModeUDP    Mode = "udp"
	ModeTLS    Mode = "tls"
)

func ParseMode(s string) Mode {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case ModeBond:
		return ModeBond
	case ModeRace:
		return ModeRace
	case ModeUDP:
		return ModeUDP
	case ModeTLS:
		return ModeTLS
	default:
		return ModeHybrid
	}
}

func (m Mode) Byte() byte {
	switch m {
	case ModeRace:
		return 2
	case ModeUDP:
		return 3
	case ModeTLS:
		return 4
	default:
		return 1
	}
}

type Frame struct {
	Version  byte
	Type     byte
	Flags    byte
	StreamID uint32
	Seq      uint32
	Payload  []byte
}

var frameWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, HeaderSize+64*1024+512)
		return &b
	},
}

func WriteFrame(w io.Writer, f *Frame) error {
	if len(f.Payload) > MaxPayloadSize {
		return fmt.Errorf("frame payload %d exceeds max %d", len(f.Payload), MaxPayloadSize)
	}
	ver := f.Version
	if ver == 0 {
		ver = Version2
	}
	total := HeaderSize + len(f.Payload)
	var buf []byte
	var poolPtr *[]byte
	if total <= HeaderSize+64*1024+512 {
		poolPtr = frameWritePool.Get().(*[]byte)
		buf = (*poolPtr)[:total]
	} else {
		buf = make([]byte, total)
	}
	buf[0] = ver
	buf[1] = f.Type
	buf[2] = f.Flags
	binary.BigEndian.PutUint32(buf[3:7], f.StreamID)
	binary.BigEndian.PutUint32(buf[7:11], f.Seq)
	binary.BigEndian.PutUint32(buf[11:15], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)
	_, err := w.Write(buf)
	if poolPtr != nil {
		frameWritePool.Put(poolPtr)
	}
	return err
}

func WriteNativeOpenTCP(w io.Writer, targetAddr string, padLen int) error {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	buf := make([]byte, 6+len(enc)+padLen)
	buf[0] = Version2
	buf[1] = TypeOpenTCP
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(enc)))
	copy(buf[4:4+len(enc)], enc)
	binary.BigEndian.PutUint16(buf[4+len(enc):6+len(enc)], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[6+len(enc):])
	}
	_, err = w.Write(buf)
	return err
}

func WriteNativeOpenTCPWithData(w io.Writer, targetAddr string, padLen int, data []byte) error {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	hdrLen := 6 + len(enc) + padLen
	buf := make([]byte, hdrLen+len(data))
	buf[0] = Version2
	buf[1] = TypeOpenTCP
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(enc)))
	copy(buf[4:4+len(enc)], enc)
	binary.BigEndian.PutUint16(buf[4+len(enc):6+len(enc)], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[6+len(enc) : hdrLen])
	}
	copy(buf[hdrLen:], data)
	_, err = w.Write(buf)
	return err
}

func ReadNativeOpenAck(r io.Reader) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if hdr[0] != 0 {
		if n > 512 {
			return &remoteOpenError{msg: "open failed"}
		}
		msg := make([]byte, n)
		if n > 0 {
			_, _ = io.ReadFull(r, msg)
		}
		return &remoteOpenError{msg: string(msg)}
	}
	if n > 512 {
		return fmt.Errorf("invalid native ack pad length: %d", n)
	}
	if n > 0 {
		var discard [512]byte
		if _, err := io.ReadFull(r, discard[:n]); err != nil {
			return err
		}
	}
	return nil
}

func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != Version1 && hdr[0] != Version2 {
		return nil, fmt.Errorf("unsupported whynet version 0x%02x", hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[11:15])
	if length > MaxPayloadSize {
		return nil, fmt.Errorf("frame length %d exceeds max %d", length, MaxPayloadSize)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	flags := hdr[2]
	if flags&FlagPadded != 0 {
		unwrapped, err := UnwrapPaddedPayload(payload)
		if err != nil {
			return nil, err
		}
		payload = unwrapped
		flags &^= FlagPadded
	}
	return &Frame{
		Version:  hdr[0],
		Type:     hdr[1],
		Flags:    flags,
		StreamID: binary.BigEndian.Uint32(hdr[3:7]),
		Seq:      binary.BigEndian.Uint32(hdr[7:11]),
		Payload:  payload,
	}, nil
}

func NewSessionID() ([SessionIDSize]byte, error) {
	var id [SessionIDSize]byte
	_, err := io.ReadFull(rand.Reader, id[:])
	return id, err
}

func CurrentAuthBucket(now time.Time) int64 {
	return now.UTC().Unix() / AuthBucketSec
}

func AuthDigest(token string, sessionID [SessionIDSize]byte, bucket int64) [32]byte {
	h := sha256.New()
	h.Write([]byte(token))
	h.Write([]byte(":"))
	h.Write([]byte(hex.EncodeToString(sessionID[:])))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(bucket, 10)))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type HelloPayload struct {
	SessionID  [SessionIDSize]byte
	TimeBucket int64
	AuthDigest [32]byte
	Mode       Mode
	UpMbps     uint32
	DownMbps   uint32
}

func EncodeHello(h HelloPayload) []byte {
	buf := make([]byte, SessionIDSize+8+32+1+4+4)
	copy(buf[0:16], h.SessionID[:])
	binary.BigEndian.PutUint64(buf[16:24], uint64(h.TimeBucket))
	copy(buf[24:56], h.AuthDigest[:])
	buf[56] = h.Mode.Byte()
	binary.BigEndian.PutUint32(buf[57:61], h.UpMbps)
	binary.BigEndian.PutUint32(buf[61:65], h.DownMbps)
	return buf
}

func EncodeAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf := make([]byte, 7)
			buf[0] = AddrIPv4
			copy(buf[1:5], ip4)
			binary.BigEndian.PutUint16(buf[5:7], uint16(port))
			return buf, nil
		}
		ip16 := ip.To16()
		buf := make([]byte, 19)
		buf[0] = AddrIPv6
		copy(buf[1:17], ip16)
		binary.BigEndian.PutUint16(buf[17:19], uint16(port))
		return buf, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid domain length %d", len(host))
	}
	buf := make([]byte, 4+len(host))
	buf[0] = AddrDomain
	buf[1] = byte(len(host))
	copy(buf[2:2+len(host)], host)
	binary.BigEndian.PutUint16(buf[2+len(host):], uint16(port))
	return buf, nil
}

func DecodeAddr(b []byte) (string, int, error) {
	if len(b) < 2 {
		return "", 0, errors.New("short address")
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 7 {
			return "", 0, errors.New("short ipv4")
		}
		return net.JoinHostPort(net.IP(b[1:5]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[5:7])))), 7, nil
	case AddrIPv6:
		if len(b) < 19 {
			return "", 0, errors.New("short ipv6")
		}
		return net.JoinHostPort(net.IP(b[1:17]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[17:19])))), 19, nil
	case AddrDomain:
		dlen := int(b[1])
		need := 2 + dlen + 2
		if len(b) < need {
			return "", 0, errors.New("short domain")
		}
		return net.JoinHostPort(string(b[2:2+dlen]), strconv.Itoa(int(binary.BigEndian.Uint16(b[2+dlen:need])))), need, nil
	default:
		return "", 0, fmt.Errorf("unknown atyp 0x%02x", b[0])
	}
}

func EncodeUDPPacket(assocID uint32, addr string, data []byte) ([]byte, error) {
	ab, err := EncodeAddr(addr)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 4+len(ab)+len(data))
	binary.BigEndian.PutUint32(buf[0:4], assocID)
	copy(buf[4:4+len(ab)], ab)
	copy(buf[4+len(ab):], data)
	return buf, nil
}

func DecodeUDPPacket(b []byte) (assocID uint32, addr string, data []byte, err error) {
	if len(b) < 6 {
		return 0, "", nil, errors.New("short udp packet")
	}
	assocID = binary.BigEndian.Uint32(b[0:4])
	var n int
	addr, n, err = DecodeAddr(b[4:])
	if err != nil {
		return 0, "", nil, err
	}
	return assocID, addr, b[4+n:], nil
}

func BuildClientTLSConfig(sni string, insecure bool, pinSHA256 string, nextProtos []string) *tls.Config {
	cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pinSHA256), ":", ""))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: sni,
		NextProtos: nextProtos,
	}
	if cleanPin != "" {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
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
	} else if insecure {
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

var ErrReorderOverflow = errors.New("whynet reorder window exceeded")

type ReorderBuffer struct {
	mu      sync.Mutex
	cond    *sync.Cond
	nextSeq uint32
	pending map[uint32][]byte
	ready   [][]byte
	cur     []byte
	finSet  bool
	finSeq  uint32
	closed  bool
	err     error
}

func NewReorderBuffer() *ReorderBuffer {
	rb := &ReorderBuffer{
		nextSeq: 1,
		pending: make(map[uint32][]byte),
	}
	rb.cond = sync.NewCond(&rb.mu)
	return rb
}

func (rb *ReorderBuffer) Push(seq uint32, data []byte) error {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return io.ErrClosedPipe
	}
	if seq == 0 || seq < rb.nextSeq {
		return nil
	}
	if _, exists := rb.pending[seq]; exists {
		return nil
	}
	if seq-rb.nextSeq >= uint32(MaxReorderChunks) || len(rb.pending) >= MaxReorderChunks {
		return ErrReorderOverflow
	}
	if len(rb.pending) > 0 && rb.pendingBytesLocked()+len(data) > MaxReorderBytes {
		return ErrReorderOverflow
	}
	if seq == rb.nextSeq {
		if len(data) > 0 {
			rb.ready = append(rb.ready, data)
		}
		rb.nextSeq++
		rb.drainLocked()
		rb.cond.Broadcast()
		return nil
	}
	// Take ownership of data (it is a freshly allocated frame payload): this
	// removes a full copy on the out-of-order path.
	rb.pending[seq] = data
	return nil
}

func (rb *ReorderBuffer) pendingBytesLocked() int {
	total := 0
	for _, chunk := range rb.pending {
		total += len(chunk)
	}
	return total
}

func (rb *ReorderBuffer) PushFin(finSeq uint32) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if !rb.finSet || finSeq < rb.finSeq {
		rb.finSet = true
		rb.finSeq = finSeq
	}
	rb.drainLocked()
	rb.cond.Broadcast()
}

func (rb *ReorderBuffer) CloseWithError(err error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return
	}
	rb.closed = true
	if err == nil {
		err = io.EOF
	}
	rb.err = err
	rb.cond.Broadcast()
}

func (rb *ReorderBuffer) drainLocked() {
	for {
		chunk, ok := rb.pending[rb.nextSeq]
		if !ok {
			break
		}
		delete(rb.pending, rb.nextSeq)
		if len(chunk) > 0 {
			rb.ready = append(rb.ready, chunk)
		}
		rb.nextSeq++
	}
}

func (rb *ReorderBuffer) Read(p []byte) (int, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for {
		if len(rb.cur) > 0 {
			n := copy(p, rb.cur)
			rb.cur = rb.cur[n:]
			return n, nil
		}
		if len(rb.ready) > 0 {
			rb.cur = rb.ready[0]
			rb.ready[0] = nil
			rb.ready = rb.ready[1:]
			continue
		}
		if rb.finSet && rb.nextSeq >= rb.finSeq {
			return 0, io.EOF
		}
		if rb.closed {
			return 0, rb.err
		}
		rb.cond.Wait()
	}
}
