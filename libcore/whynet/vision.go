package whynet

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

const (
	VisionStopFrames   = 6
	VisionMaxChunk     = 15800
	visionRawMarkerPad = 0xFFFF
	visionIdleTTL      = 55 * time.Second
)

// VisionConn implements N.EarlyConn over a dedicated 1-to-1 WhyTLS TCP BBR connection:
//   - First Write(p) coalesces [TypeVisionOpenTCP(targetAddr) + first shaped chunk] in 0-RTT.
//   - Shapes the first VisionStopFrames writes with random padding to defeat TLS-in-TLS DPI.
//   - Switches to 100% raw unframed net.Conn I/O right after frame #VisionStopFrames
//     (zero 15B headers, zero per-chunk heap allocs, zero ReorderBuffer, full TCP BBR speed!).
type VisionConn struct {
	net.Conn
	targetAddr string
	openSent   atomic.Bool

	writeMu    sync.Mutex
	writesSent int
	txRaw      atomic.Bool

	readMu  sync.Mutex
	rxRaw   atomic.Bool
	rxRem   int
	rxPad   int
	onBytes func(n uint64)
	onClose func()
	closed  atomic.Bool
}

func NewClientVisionConn(conn net.Conn, targetAddr string, onBytes func(uint64), onClose func()) *VisionConn {
	return &VisionConn{
		Conn:       conn,
		targetAddr: targetAddr,
		onBytes:    onBytes,
		onClose:    onClose,
	}
}

func (v *VisionConn) NeedHandshake() bool {
	return !v.openSent.Load()
}

func encodeVisionOpenFrame(targetAddr string) ([]byte, error) {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	padLen := 32 + RandIntn(97)
	padded := WrapPaddedPayload(enc, padLen)
	buf := make([]byte, HeaderSize+len(padded))
	buf[0] = Version2
	buf[1] = TypeVisionOpenTCP
	buf[2] = FlagHighPrio | FlagPadded
	binary.BigEndian.PutUint32(buf[11:15], uint32(len(padded)))
	copy(buf[HeaderSize:], padded)
	return buf, nil
}

func (v *VisionConn) ensureOpenSent() error {
	if v.openSent.Load() {
		return nil
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.openSent.Load() {
		return nil
	}
	hdr, err := encodeVisionOpenFrame(v.targetAddr)
	if err != nil {
		return err
	}
	if _, err := v.Conn.Write(hdr); err != nil {
		return err
	}
	v.openSent.Store(true)
	return nil
}

func (v *VisionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if v.txRaw.Load() {
		n, err := v.Conn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n))
		}
		return n, err
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.txRaw.Load() {
		n, err := v.Conn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n))
		}
		return n, err
	}

	var openPrefix []byte
	if !v.openSent.Load() {
		var err error
		openPrefix, err = encodeVisionOpenFrame(v.targetAddr)
		if err != nil {
			return 0, err
		}
	}

	totalWritten := 0
	for len(p) > 0 && !v.txRaw.Load() {
		n := len(p)
		if n > VisionMaxChunk {
			n = VisionMaxChunk
		}
		padLen := 0
		if n >= 32 && n <= 6144 {
			padLen = 32 + RandIntn(193)
		}
		v.writesSent++
		switchToRaw := v.writesSent >= VisionStopFrames
		markerLen := 0
		if switchToRaw {
			markerLen = 4
		}

		frameLen := len(openPrefix) + 4 + n + padLen + markerLen
		buf := make([]byte, frameLen)
		off := 0
		if len(openPrefix) > 0 {
			copy(buf[off:], openPrefix)
			off += len(openPrefix)
			openPrefix = nil
		}
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(n))
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(padLen))
		off += 4
		copy(buf[off:off+n], p[:n])
		off += n
		if padLen > 0 {
			_, _ = rand.Read(buf[off : off+padLen])
			off += padLen
		}
		if switchToRaw {
			buf[off] = 0
			buf[off+1] = 0
			buf[off+2] = 0xFF
			buf[off+3] = 0xFF
		}

		if _, err := v.Conn.Write(buf); err != nil {
			return totalWritten, err
		}
		v.openSent.Store(true)
		if switchToRaw {
			v.txRaw.Store(true)
		}
		totalWritten += n
		p = p[n:]
	}

	if len(p) > 0 {
		n, err := v.Conn.Write(p)
		totalWritten += n
		if totalWritten > 0 && v.onBytes != nil {
			v.onBytes(uint64(totalWritten))
		}
		return totalWritten, err
	}
	if totalWritten > 0 && v.onBytes != nil {
		v.onBytes(uint64(totalWritten))
	}
	return totalWritten, nil
}

func (v *VisionConn) Read(p []byte) (int, error) {
	if v.rxRaw.Load() {
		n, err := v.Conn.Read(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n))
		}
		return n, err
	}
	if !v.openSent.Load() {
		if err := v.ensureOpenSent(); err != nil {
			return 0, err
		}
	}

	v.readMu.Lock()
	defer v.readMu.Unlock()

	for {
		if v.rxRaw.Load() {
			n, err := v.Conn.Read(p)
			if n > 0 && v.onBytes != nil {
				v.onBytes(uint64(n))
			}
			return n, err
		}
		if v.rxRem > 0 {
			lim := len(p)
			if lim > v.rxRem {
				lim = v.rxRem
			}
			n, err := v.Conn.Read(p[:lim])
			v.rxRem -= n
			if v.rxRem == 0 && v.rxPad > 0 {
				var discard [512]byte
				for v.rxPad > 0 {
					d := v.rxPad
					if d > len(discard) {
						d = len(discard)
					}
					if _, derr := io.ReadFull(v.Conn, discard[:d]); derr != nil {
						if n > 0 {
							return n, nil
						}
						return 0, derr
					}
					v.rxPad -= d
				}
			}
			if n > 0 && v.onBytes != nil {
				v.onBytes(uint64(n))
			}
			return n, err
		}

		var hdr [4]byte
		if _, err := io.ReadFull(v.Conn, hdr[:]); err != nil {
			return 0, err
		}
		dataLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		padLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if dataLen == 0 && padLen == visionRawMarkerPad {
			v.rxRaw.Store(true)
			continue
		}
		if dataLen == 0 {
			if padLen > 4096 {
				return 0, errors.New("whytls vision invalid pad length")
			}
			if padLen > 0 {
				var discard [512]byte
				rem := padLen
				for rem > 0 {
					d := rem
					if d > len(discard) {
						d = len(discard)
					}
					if _, err := io.ReadFull(v.Conn, discard[:d]); err != nil {
						return 0, err
					}
					rem -= d
				}
			}
			continue
		}
		if padLen > 4096 {
			return 0, fmt.Errorf("whytls vision invalid chunk pad: %d", padLen)
		}
		v.rxRem = dataLen
		v.rxPad = padLen
	}
}

func (v *VisionConn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(v)
	return err
}

func (v *VisionConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	return common.Error(v.Write(buffer.Bytes()))
}

func (v *VisionConn) CloseWrite() error {
	if cw, ok := v.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (v *VisionConn) Close() error {
	if v.closed.CompareAndSwap(false, true) && v.onClose != nil {
		v.onClose()
	}
	return v.Conn.Close()
}

// visionIdleEntry stores a pre-warmed Ghost-Gate-authenticated WhyTLS TLS 1.3 connection.
type visionIdleEntry struct {
	conn      net.Conn
	createdAt time.Time
}

// visionPool maintains pre-warmed idle WhyTLS-Vision TLS 1.3 connections so that at t=0ms
// when a speedtest or heavy download opens 8-16 parallel flows, TCP BBR pipes fire in 0-RTT!
type visionPool struct {
	mu      sync.Mutex
	idle    []visionIdleEntry
	maxIdle int
	dialFn  func(ctx context.Context) (net.Conn, error)
	dialing atomic.Int32
	closed  atomic.Bool
}

func newVisionPool(maxIdle int, dialFn func(ctx context.Context) (net.Conn, error)) *visionPool {
	if maxIdle < 1 {
		maxIdle = 1
	}
	return &visionPool{
		maxIdle: maxIdle,
		dialFn:  dialFn,
	}
}

func (p *visionPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked()
	return len(p.idle)
}

func (p *visionPool) pruneLocked() {
	now := time.Now()
	kept := p.idle[:0]
	for _, e := range p.idle {
		if now.Sub(e.createdAt) < visionIdleTTL {
			kept = append(kept, e)
		} else {
			_ = e.conn.Close()
		}
	}
	p.idle = kept
}

// Acquire returns a fresh pre-warmed WhyTLS connection in 0ms, or nil if pool is empty.
func (p *visionPool) Acquire() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked()
	if len(p.idle) == 0 {
		return nil
	}
	// LIFO: pick the freshest connection first.
	last := p.idle[len(p.idle)-1]
	p.idle = p.idle[:len(p.idle)-1]
	return last.conn
}

// Prewarm asynchronously fills the idle pool up to target (bounded by maxIdle).
func (p *visionPool) Prewarm(ctx context.Context, target int) {
	if p.closed.Load() {
		return
	}
	if target > p.maxIdle {
		target = p.maxIdle
	}
	have := p.Len()
	inFlight := int(p.dialing.Load())
	need := target - (have + inFlight)
	if need <= 0 {
		return
	}
	for i := 0; i < need; i++ {
		p.dialing.Add(1)
		go func() {
			defer p.dialing.Add(-1)
			dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			conn, err := p.dialFn(dctx)
			if err != nil {
				return
			}
			p.mu.Lock()
			if p.closed.Load() || len(p.idle) >= p.maxIdle {
				p.mu.Unlock()
				_ = conn.Close()
				return
			}
			p.idle = append(p.idle, visionIdleEntry{conn: conn, createdAt: time.Now()})
			p.mu.Unlock()
		}()
	}
}

func (p *visionPool) CloseAll() {
	p.closed.Store(true)
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, e := range idle {
		_ = e.conn.Close()
	}
}
