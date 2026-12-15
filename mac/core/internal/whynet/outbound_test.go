package whynet

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	singbufio "github.com/sagernet/sing/common/bufio"
)

func TestFrameAndReorder(t *testing.T) {
	rawPayload := []byte("hello-whynet-nb4a-v2-stealth")
	f := &Frame{
		Version:  Version2,
		Type:     TypeData,
		Flags:    FlagDup | FlagPadded,
		StreamID: 7,
		Seq:      42,
		Payload:  WrapPaddedPayload(rawPayload, 96),
	}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, f); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.StreamID != f.StreamID || got.Seq != f.Seq || !bytes.Equal(got.Payload, rawPayload) {
		t.Fatalf("frame mismatch: got=%+v want=%q", got, rawPayload)
	}

	rb := NewReorderBuffer()
	if err := rb.Push(2, []byte("world")); err != nil {
		t.Fatalf("Push(2): %v", err)
	}
	if err := rb.Push(1, []byte("hello ")); err != nil {
		t.Fatalf("Push(1): %v", err)
	}
	if err := rb.Push(2, []byte("world")); err != nil {
		t.Fatalf("duplicate Push(2): %v", err)
	}
	rb.PushFin(3)

	all, err := io.ReadAll(rb)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(all) != "hello world" {
		t.Fatalf("unexpected reordered output: %q", string(all))
	}
}

func TestStealthPacketConnRoundTripAndSilentDrop(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	srvPC := NewStealthPacketConn(srvRaw, "nb4a-secret")
	cliPC := NewStealthPacketConn(cliRaw, "nb4a-secret")

	// Send both Long Header (Initial) and Short Header (1-RTT) QUIC-like packets.
	for _, firstByte := range []byte{0xc3, 0x41} {
		msg := make([]byte, 1200)
		msg[0] = firstByte
		copy(msg[1:], []byte("WHYNET_V2_UDP_STEALTH_PAYLOAD"))
		if _, err := cliPC.WriteTo(msg, srvRaw.LocalAddr()); err != nil {
			t.Fatalf("WriteTo(0x%02x): %v", firstByte, err)
		}
		_ = srvPC.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, 2048)
		n, _, err := srvPC.ReadFrom(got)
		if err != nil {
			t.Fatalf("ReadFrom(0x%02x): %v", firstByte, err)
		}
		if !bytes.Equal(got[:n], msg) {
			t.Fatalf("round-trip mismatch for 0x%02x: got len=%d want len=%d", firstByte, n, len(msg))
		}
	}

	// Send garbage unauthenticated packet -> must be silently dropped until deadline!
	_, _ = cliRaw.WriteTo([]byte("unauthenticated-gfw-probe-packet-1234567890"), srvRaw.LocalAddr())
	_ = srvPC.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	got := make([]byte, 2048)
	if n, _, err := srvPC.ReadFrom(got); err == nil {
		t.Fatalf("expected silent drop on unauthenticated UDP probe, got %d bytes", n)
	}
}

func TestOutboundRegistration(t *testing.T) {
	reg := outbound.NewRegistry()
	RegisterOutbound(reg)

	rawOpts, ok := reg.CreateOptions(Type)
	if !ok {
		t.Fatal("whynet outbound type not registered")
	}
	opts, ok := rawOpts.(*Options)
	if !ok {
		t.Fatalf("unexpected options type: %T", rawOpts)
	}
	opts.ServerOptions = option.ServerOptions{Server: "127.0.0.1", ServerPort: 8443}
	opts.Token = "test-token"
	opts.Mode = "hybrid"
	opts.Insecure = true

	ob, err := reg.CreateOutbound(context.Background(), nil, nil, "whynet-out", Type, opts)
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	if ob.Type() != Type || ob.Tag() != "whynet-out" {
		t.Fatalf("unexpected outbound metadata: type=%s tag=%s", ob.Type(), ob.Tag())
	}
}

type bufTrackConn struct {
	net.Conn
	rxBuf int
	txBuf int
}

func (b *bufTrackConn) SetReadBuffer(n int) error  { b.rxBuf = n; return nil }
func (b *bufTrackConn) SetWriteBuffer(n int) error { b.txBuf = n; return nil }

func TestStealthPacketConnBufferUnwrap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	base := &bufTrackConn{Conn: c1}
	unbind := singbufio.NewUnbindPacketConn(base)
	stealth := NewStealthPacketConn(unbind, "unwrap-test")

	sb, ok := stealth.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		t.Fatalf("stealth conn missing SetReadBuffer/SetWriteBuffer")
	}
	if err := sb.SetReadBuffer(7 * 1024 * 1024); err != nil {
		t.Fatalf("SetReadBuffer: %v", err)
	}
	if err := sb.SetWriteBuffer(7 * 1024 * 1024); err != nil {
		t.Fatalf("SetWriteBuffer: %v", err)
	}
	if base.rxBuf != 7*1024*1024 || base.txBuf != 7*1024*1024 {
		t.Fatalf("expected buffer settings to reach underlying UDP socket, got rx=%d tx=%d", base.rxBuf, base.txBuf)
	}
}

func TestHybridClientCloseWithActiveUDPNoDeadlock(t *testing.T) {
	cli, err := newHybridClient(nil, Options{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 8443},
		Token:         "deadlock-regression-token",
		Mode:          "hybrid",
	})
	if err != nil {
		t.Fatal(err)
	}
	pc1 := cli.listenUDP()
	pc2 := cli.listenUDP()
	_ = pc1
	_ = pc2

	done := make(chan struct{})
	go func() {
		_ = cli.close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("hybridClient.close() deadlocked with active UDP associations!")
	}
}
