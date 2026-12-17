package whynet

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"libcore/whynet/whybbr"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
	hycong "github.com/sagernet/sing-quic/hysteria/congestion"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	singbufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	// MaxTLSPoolSize caps the warm WhyTLS 1-to-1 connection pool (eliminates cross-stream HoL).
	MaxTLSPoolSize = 8
	// StreamChunkSize aligns exactly to one 16,384-byte TLS 1.3 plaintext record (15 + 16369 = 16384B).
	StreamChunkSize        = 16384 - HeaderSize
	MaxQUICDatagramPayload = 1150
)

type laneKind string

const (
	laneTLS laneKind = "tls"
	laneUDP laneKind = "udp"
)

type lane struct {
	kind      laneKind
	rwc       io.ReadWriteCloser
	bw        *bufio.Writer
	quicConn  quic.Connection
	pktConn   net.PacketConn
	stealthPC net.PacketConn
	fecMu     sync.Mutex
	fecEnc    atomic.Pointer[DatagramFECEncoder]
	fecDec    atomic.Pointer[DatagramFECDecoder]
	writeMu   sync.Mutex

	healthy        atomic.Bool
	closed         atomic.Bool
	activeStreams  atomic.Int32
	rttNs          atomic.Int64
	minRttNs       atomic.Int64
	rttSamples     atomic.Uint32
	inflatedStreak atomic.Int32
	jitterNs       atomic.Int64
	inFlight       atomic.Int64
	lastRxNano     atomic.Int64
	lastDataNano   atomic.Int64
}

func newLane(kind laneKind, rwc io.ReadWriteCloser, qconn quic.Connection, pconn net.PacketConn) *lane {
	l := &lane{kind: kind, rwc: rwc, quicConn: qconn, pktConn: pconn}
	if kind == laneTLS {
		l.bw = bufio.NewWriterSize(rwc, 128*1024)
	}
	l.healthy.Store(true)
	now := time.Now().UnixNano()
	l.lastRxNano.Store(now)
	l.lastDataNano.Store(now)
	if kind == laneUDP {
		l.rttNs.Store(int64(20 * time.Millisecond))
	} else {
		l.rttNs.Store(int64(25 * time.Millisecond))
	}
	return l
}

func (l *lane) touchRx() {
	if l != nil {
		l.lastRxNano.Store(time.Now().UnixNano())
	}
}

func (l *lane) idleDuration() time.Duration {
	if l == nil {
		return time.Hour
	}
	last := l.lastRxNano.Load()
	if last <= 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

func (l *lane) dataIdleDuration() time.Duration {
	if l == nil {
		return time.Hour
	}
	if l.activeStreams.Load() > 0 {
		return 0
	}
	last := l.lastDataNano.Load()
	if last <= 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

func (l *lane) isHealthy() bool { return l != nil && l.healthy.Load() && !l.closed.Load() }

func (l *lane) enableDatagramFEC(on bool) {
	if l == nil || l.quicConn == nil {
		return
	}
	if !on {
		if enc := l.fecEnc.Load(); enc != nil {
			enc.SetEnabled(false)
		}
		return
	}
	l.fecMu.Lock()
	enc := l.fecEnc.Load()
	if enc == nil && !l.closed.Load() {
		enc = NewDatagramFECEncoder(func(b []byte) error {
			if !l.isHealthy() || l.quicConn == nil {
				return io.ErrClosedPipe
			}
			return l.quicConn.SendDatagram(b)
		})
		l.fecEnc.Store(enc)
	}
	l.fecMu.Unlock()
	if enc != nil {
		enc.SetEnabled(true)
	}
}

func (l *lane) setLossRate(loss float64) {
	if l == nil {
		return
	}
	if enc := l.fecEnc.Load(); enc != nil {
		enc.SetLossRate(loss)
	}
	if l.stealthPC != nil {
		SetStealthLossRate(l.stealthPC, loss)
	}
}

func (l *lane) close() error {
	if l == nil || !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.healthy.Store(false)
	if enc := l.fecEnc.Load(); enc != nil {
		enc.Close()
	}
	err := l.rwc.Close()
	if l.quicConn != nil {
		_ = l.quicConn.CloseWithError(0, "lane closed")
	}
	if l.pktConn != nil {
		_ = l.pktConn.Close()
	}
	return err
}

func (l *lane) writeFrame(f *Frame) error {
	if !l.isHealthy() {
		return io.ErrClosedPipe
	}
	sz := int64(HeaderSize + len(f.Payload))
	l.inFlight.Add(sz)
	defer l.inFlight.Add(-sz)

	l.writeMu.Lock()
	if wd, ok := l.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(6 * time.Second))
	}
	var err error
	if l.bw != nil {
		err = WriteFrame(l.bw, f)
		if err == nil {
			err = l.bw.Flush()
		}
	} else {
		err = WriteFrame(l.rwc, f)
	}
	l.writeMu.Unlock()
	if err != nil {
		l.healthy.Store(false)
		_ = l.close()
	} else if f.Type != TypePing && f.Type != TypePong && f.Type != TypePad {
		l.lastDataNano.Store(time.Now().UnixNano())
	}
	return err
}

func (l *lane) recordRTT(sample time.Duration) {
	if sample <= 0 {
		sample = 100 * time.Microsecond
	}
	n := l.rttSamples.Add(1)
	if n == 1 {
		// Seed directly from first real PONG sample (no fake 20ms/25ms placeholder skew!).
		l.rttNs.Store(int64(sample))
		l.minRttNs.Store(int64(sample))
		l.jitterNs.Store(0)
		return
	}
	prev := time.Duration(l.rttNs.Load())
	next := (prev*3 + sample) / 4
	diff := sample - prev
	if diff < 0 {
		diff = -diff
	}
	prevJ := time.Duration(l.jitterNs.Load())
	l.rttNs.Store(int64(next))
	l.jitterNs.Store(int64((prevJ*3 + diff) / 4))
	for {
		curMin := l.minRttNs.Load()
		if curMin > 0 && int64(sample) >= curMin {
			break
		}
		if l.minRttNs.CompareAndSwap(curMin, int64(sample)) {
			break
		}
	}
}

// updateMeltState evaluates sustained severe RTT inflation against this lane's own
// minRTT baseline AND a healthy peer lane so normal full-speed download bufferbloat
// never false-triggers fallback to WhyTLS.
func (l *lane) updateMeltState(peer *lane) {
	if l == nil || peer == nil || !peer.isHealthy() {
		if l != nil {
			l.inflatedStreak.Store(0)
		}
		return
	}
	if l.rttSamples.Load() < 2 || peer.rttSamples.Load() < 2 {
		l.inflatedStreak.Store(0)
		return
	}
	curRTT := time.Duration(l.rttNs.Load())
	minRTT := time.Duration(l.minRttNs.Load())
	peerRTT := time.Duration(peer.rttNs.Load())
	if minRTT <= 0 {
		minRTT = curRTT
	}
	selfSevere := curRTT > minRTT*3 && curRTT-minRTT > 250*time.Millisecond
	peerSevere := peerRTT > 0 && curRTT*2 > peerRTT*5 && curRTT-peerRTT > 180*time.Millisecond
	if selfSevere && peerSevere {
		if l.inflatedStreak.Load() < 5 {
			l.inflatedStreak.Add(1)
		}
	} else {
		l.inflatedStreak.Store(0)
	}
}

func (l *lane) isMelted(peer *lane) bool {
	if l == nil || peer == nil || !peer.isHealthy() {
		return false
	}
	if l.rttSamples.Load() < 2 || peer.rttSamples.Load() < 2 {
		return false
	}
	return l.inflatedStreak.Load() >= 2
}

func (l *lane) score() float64 {
	if !l.isHealthy() {
		return 1e18
	}
	rttMs := float64(l.rttNs.Load()) / float64(time.Millisecond)
	if rttMs < 0.2 {
		rttMs = 0.2
	}
	jitMs := float64(l.jitterNs.Load()) / float64(time.Millisecond)
	inFlightKB := float64(l.inFlight.Load()) / 1024.0
	return rttMs + 0.5*jitMs + inFlightKB*0.08
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.br.Read(p) }

type hybridClient struct {
	dialer        N.Dialer
	server        M.Socksaddr
	udpServer     M.Socksaddr
	serverAddr    string
	udpServerAddr string
	token         string
	sni           string
	mode          Mode
	insecure      bool
	pinSHA256     string
	upMbps        uint32
	downMbps      uint32
	padProfile    WhyTLSPadProfile

	id     [SessionIDSize]byte
	ctx    context.Context
	cancel context.CancelFunc

	laneMu   sync.RWMutex
	tlsLanes []*lane // Parallel WhyTLS mux fallback pool (up to MaxTLSPoolSize)
	udpLane  *lane   // Primary WhyUDP QUIC connection (datagrams + native streams)
	udpLanes []*lane // Multi-QUIC WhyUDP pool (up to 2 distinct 5-tuple QUIC conns on >=640MiB hosts)

	vision       *visionPool // Pre-warmed 0-RTT WhyTLS-Vision zero-framing direct TCP BBR pool
	activeVision atomic.Int32

	// Real-time EWMA goodput telemetry (updated every 500ms, zero time.Now() per packet!)
	udpBytes      atomic.Uint64
	visionBytes   atomic.Uint64
	udpEwmaBps    atomic.Uint64
	visionEwmaBps atomic.Uint64

	stripeCounter atomic.Uint64
	tlsRR         atomic.Uint64
	udpRR         atomic.Uint64
	scalingTLS    atomic.Bool

	streamMu     sync.RWMutex
	streams      map[uint32]*hybridStream
	nextStreamID atomic.Uint32
	activeNative atomic.Int32

	udpMu       sync.RWMutex
	udpAssocs   map[uint32]*udpPacketConn
	nextAssocID atomic.Uint32

	redialTLSCh chan struct{}
	redialUDPCh chan struct{}
	closed      atomic.Bool
}

func newHybridClient(d N.Dialer, opts Options) (*hybridClient, error) {
	sid, err := NewSessionID()
	if err != nil {
		return nil, err
	}
	srv := opts.ServerOptions.Build()
	udpSrv := srv
	if opts.UDPPort > 0 {
		udpSrv = M.Socksaddr{
			Addr: srv.Addr,
			Fqdn: srv.Fqdn,
			Port: opts.UDPPort,
		}
	}
	// WhyTLS Zero-SNI by default: leave SNI empty unless user explicitly configured one!
	// Size the reassembly budget once from host RAM. On a small Android device
	// this drops the per-stream window from ~32MiB to ~256KiB, eliminating the
	// GC/OOM spikes that a speed test could trigger.
	SetReorderBudget(whynetReorderBudgetBytes(), whynetReorderChunks())
	sni := strings.TrimSpace(opts.SNI)
	ctx, cancel := context.WithCancel(context.Background())
	c := &hybridClient{
		dialer:        d,
		server:        srv,
		udpServer:     udpSrv,
		serverAddr:    srv.String(),
		udpServerAddr: udpSrv.String(),
		token:         opts.Token,
		sni:           sni,
		mode:          ParseMode(opts.Mode),
		insecure:      opts.Insecure,
		pinSHA256:     opts.PinSHA256,
		upMbps:        opts.UpMbps,
		downMbps:      opts.DownMbps,
		padProfile:    NewWhyTLSPadProfile(opts.Token, sid),
		id:            sid,
		ctx:           ctx,
		cancel:        cancel,
		streams:       make(map[uint32]*hybridStream),
		udpAssocs:     make(map[uint32]*udpPacketConn),
		redialTLSCh:   make(chan struct{}, 1),
		redialUDPCh:   make(chan struct{}, 1),
	}
	c.nextStreamID.Store(1)
	maxVisionIdle := 4
	if whynetLowMemory() {
		maxVisionIdle = 1
	}
	c.vision = newVisionPool(maxVisionIdle, c.dialRawWhyTLS)
	return c, nil
}

func (c *hybridClient) maxUDPLanes() int {
	if whynetLowMemory() || c.mode == ModeTLS || c.mode == ModeHybrid {
		return 1
	}
	// ModeUDP & ModeBond use 2 independent-5-tuple WhyUDP QUIC connections on >=640 MiB hosts;
	// ModeHybrid stays on 1 clean QUIC BBR lane to eliminate cross-connection queue collision & jitter.
	return 2
}

func (c *hybridClient) pickBestUDPLaneLocked() *lane {
	var best *lane
	var bestLoad int32
	n := len(c.udpLanes)
	if n == 0 {
		if c.udpLane.isHealthy() && c.udpLane.quicConn != nil {
			return c.udpLane
		}
		return nil
	}
	// Prefer the primary ECMP-selected QUIC lane when idle (single-stream low latency),
	// and stripe evenly across both QUIC lanes as soon as concurrent streams open!
	if c.udpLane.isHealthy() && c.udpLane.quicConn != nil && c.udpLane.activeStreams.Load() == 0 {
		return c.udpLane
	}
	start := int(c.udpRR.Add(1) % uint64(n))
	for i := 0; i < n; i++ {
		cand := c.udpLanes[(start+i)%n]
		if !cand.isHealthy() || cand.quicConn == nil {
			continue
		}
		load := cand.activeStreams.Load()
		if best == nil || load < bestLoad {
			best = cand
			bestLoad = load
		}
	}
	return best
}

func (c *hybridClient) goodputLoop() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	var prevUDP, prevVis uint64
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			curUDP := c.udpBytes.Load()
			curVis := c.visionBytes.Load()
			dUDP := (curUDP - prevUDP) * 2 // bytes/sec
			dVis := (curVis - prevVis) * 2
			prevUDP, prevVis = curUDP, curVis

			if dUDP > 0 {
				old := c.udpEwmaBps.Load()
				if old == 0 {
					c.udpEwmaBps.Store(dUDP)
				} else {
					c.udpEwmaBps.Store((old*3 + dUDP) / 4)
				}
			}
			if dVis > 0 {
				old := c.visionEwmaBps.Load()
				if old == 0 {
					c.visionEwmaBps.Store(dVis)
				} else {
					c.visionEwmaBps.Store((old*3 + dVis) / 4)
				}
			}
		}
	}
}

func (c *hybridClient) idHex() string { return hex.EncodeToString(c.id[:]) }

func (c *hybridClient) tlsLaneCount() int {
	c.laneMu.RLock()
	n := 0
	for _, l := range c.tlsLanes {
		if l.isHealthy() {
			n++
		}
	}
	c.laneMu.RUnlock()
	return n
}

func (c *hybridClient) pickBestTLSLaneLocked() *lane {
	var healthy []*lane
	for _, l := range c.tlsLanes {
		if l.isHealthy() {
			healthy = append(healthy, l)
		}
	}
	if len(healthy) == 0 {
		return nil
	}
	if len(healthy) == 1 {
		return healthy[0]
	}
	// Prefer idle WhyTLS lanes (activeStreams == 0) for true 1-to-1 stream isolation!
	start := int(c.tlsRR.Add(1) % uint64(len(healthy)))
	best := healthy[start]
	bestLoad := best.activeStreams.Load()
	bestScore := best.score()
	for i := 1; i < len(healthy); i++ {
		cand := healthy[(start+i)%len(healthy)]
		load := cand.activeStreams.Load()
		sc := cand.score()
		if load < bestLoad || (load == bestLoad && sc < bestScore) {
			best = cand
			bestLoad = load
			bestScore = sc
		}
	}
	return best
}

func (c *hybridClient) hasHealthyLane() bool {
	c.laneMu.RLock()
	ok := c.udpLane.isHealthy()
	if !ok {
		for _, tl := range c.tlsLanes {
			if tl.isHealthy() {
				ok = true
				break
			}
		}
	}
	c.laneMu.RUnlock()
	return ok
}

func (c *hybridClient) connect(ctx context.Context) error {
	wantUDP := c.mode != ModeTLS
	wantTLS := c.mode == ModeTLS || c.mode == ModeRace

	type res struct {
		k   laneKind
		err error
	}
	ch := make(chan res, 2)
	expected := 0
	var tlsStarted atomic.Bool
	startTLS := func() {
		if !tlsStarted.CompareAndSwap(false, true) {
			return
		}
		go func() {
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			defer cancel()
			ch <- res{laneTLS, c.dialTLS(dctx)}
		}()
	}

	if wantTLS {
		expected++
		startTLS()
	}
	if wantUDP {
		expected++
		go func() {
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			defer cancel()
			ch <- res{laneUDP, c.dialUDP(dctx)}
		}()
	}

	var tlsErr, udpErr error
	received := 0

	// Happy-Eyeballs Lazy Standby (ModeHybrid / ModeUDP):
	// - Dial WhyUDP first with ZERO background TCP overhead when UDP is healthy.
	// - If WhyUDP does not finish within 250ms (e.g. UDP blocked/firewalled) or fails,
	//   immediately launch WhyTLS so failover completes seamlessly!
	var fallbackTimer *time.Timer
	var fallbackCh <-chan time.Time
	if wantUDP && !wantTLS {
		fallbackTimer = time.NewTimer(250 * time.Millisecond)
		fallbackCh = fallbackTimer.C
		defer fallbackTimer.Stop()
	}

	for received < expected {
		select {
		case r := <-ch:
			received++
			if r.k == laneTLS {
				tlsErr = r.err
			} else {
				udpErr = r.err
				if r.err != nil && !tlsStarted.Load() {
					// WhyUDP failed immediately -> launch WhyTLS failover right now!
					expected++
					startTLS()
				}
			}
			if r.err == nil {
				if r.k == laneUDP || !wantUDP || received >= expected {
					goto connected
				}
			}
		case <-fallbackCh:
			fallbackCh = nil
			if !tlsStarted.Load() {
				expected++
				startTLS()
			}
		case <-ctx.Done():
			goto connected
		}
	}

connected:
	if !c.hasHealthyLane() {
		return fmt.Errorf("whynet connect tcp=%s udp=%s failed (whytls=%v, udp=%v)", c.serverAddr, c.udpServerAddr, tlsErr, udpErr)
	}

	if rem := expected - received; rem > 0 {
		go func(n int) {
			for i := 0; i < n; i++ {
				select {
				case <-c.ctx.Done():
					return
				case r := <-ch:
					if r.err != nil {
						c.signalRedial(r.k)
					}
				}
			}
		}(rem)
	}

	go c.probeLoop()
	go c.goodputLoop()
	go c.redialLoop(laneTLS, c.redialTLSCh)
	if wantTLS && tlsErr != nil {
		c.signalRedial(laneTLS)
	}
	if wantUDP {
		go c.redialLoop(laneUDP, c.redialUDPCh)
		if udpErr != nil {
			c.signalRedial(laneUDP)
		}
	}
	// Pre-warm strategy:
	//   - ModeHybrid / ModeUDP: pre-warm 2nd independent-5-tuple WhyUDP QUIC conn on >=640 MiB
	//     hosts for 2-core Android decrypt & 2x SO_RCVBUF (zero TCP-vs-UDP BBR collision!),
	//     plus 1 silent WhyTLS-Vision standby for instant 0ms failover if UDP is blocked/melted.
	//   - ModeBond: 2x QUIC + 2 pre-warmed WhyTLS-Vision for dual-QoS simultaneous bonding.
	if (c.mode == ModeHybrid || c.mode == ModeUDP || c.mode == ModeBond) && c.maxUDPLanes() > 1 {
		go func() {
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			defer cancel()
			_ = c.dialUDPSecondary(dctx)
		}()
	}
	if c.mode == ModeBond || (c.mode == ModeHybrid && !whynetLowMemory()) {
		c.vision.Prewarm(c.ctx, 4)
	} else if c.mode == ModeHybrid || c.mode == ModeTLS {
		c.vision.Prewarm(c.ctx, 1)
	}
	return nil
}

func (c *hybridClient) signalRedial(k laneKind) {
	if c.closed.Load() {
		return
	}
	if k == laneTLS {
		if c.tlsLaneCount() > 0 {
			return
		}
		select {
		case c.redialTLSCh <- struct{}{}:
		default:
		}
	} else {
		select {
		case c.redialUDPCh <- struct{}{}:
		default:
		}
	}
}

// ensureHybridTLSPool spins up parallel WhyTLS 1-to-1 TCP BBR lanes on demand when
// multi-stream concurrency (e.g. speedtest / large downloads) is detected in ModeHybrid,
// enabling TRUE UDP+TCP dual-plane bandwidth aggregation!
func (c *hybridClient) ensureHybridTLSPool(desired int) {
	if c.closed.Load() || c.mode == ModeUDP {
		return
	}
	if desired > MaxTLSPoolSize {
		desired = MaxTLSPoolSize
	}
	tlsCount := c.tlsLaneCount()
	if tlsCount >= desired {
		return
	}
	if !c.scalingTLS.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.scalingTLS.Store(false)
		need := desired - c.tlsLaneCount()
		if need > 3 {
			need = 3 // Dial up to 3 parallel WhyTLS BBR lanes per burst
		}
		var wg sync.WaitGroup
		for i := 0; i < need; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dctx, cancel := context.WithTimeout(c.ctx, 6*time.Second)
				defer cancel()
				_ = c.dialTLS(dctx)
			}()
		}
		wg.Wait()
	}()
}

func (c *hybridClient) maybeScaleWhyTLSPool() {
	tlsCount := c.tlsLaneCount()
	if tlsCount >= MaxTLSPoolSize || c.closed.Load() {
		return
	}
	c.streamMu.RLock()
	active := len(c.streams)
	c.streamMu.RUnlock()

	if tlsCount == 0 {
		if active > 0 {
			c.ensureHybridTLSPool(2)
		}
		return
	}
	if active == 0 || active < tlsCount {
		return
	}
	c.ensureHybridTLSPool(tlsCount + 1)
}

func (c *hybridClient) redialLoop(k laneKind, ch <-chan struct{}) {
	backoff := time.Second
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ch:
		}
		for {
			if c.ctx.Err() != nil {
				return
			}
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			var err error
			if k == laneTLS {
				err = c.dialTLS(dctx)
			} else {
				err = c.dialUDP(dctx)
			}
			cancel()
			if err == nil {
				backoff = time.Second
				break
			}
			t := time.NewTimer(backoff)
			select {
			case <-c.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
		}
	}
}

// dialRawWhyTLS opens a Ghost-Gate-authenticated Chrome uTLS 1.3 connection ready for
// 0-RTT WhyTLS-Vision (TypeVisionOpenTCP) with zero extra Hello round-trip.
func (c *hybridClient) dialRawWhyTLS(ctx context.Context) (net.Conn, error) {
	rawConn, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.server)
	if err != nil {
		return nil, err
	}
	conn, err := DialWhyTLS(ctx, rawConn, c.sni, c.token, c.insecure, c.pinSHA256)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *hybridClient) dialTLS(ctx context.Context) error {
	// Dial through sing-box dialer so NekoBoxForAndroid VpnService.protect(fd) & detour work natively!
	rawConn, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.server)
	if err != nil {
		return err
	}
	// WhyTLS: Zero-SNI Chrome uTLS + hidden 32-byte anti-replay SessionID HMAC!
	conn, err := DialWhyTLS(ctx, rawConn, c.sni, c.token, c.insecure, c.pinSHA256)
	if err != nil {
		_ = rawConn.Close()
		return err
	}

	bucket := CurrentAuthBucket(time.Now())
	digest := AuthDigest(c.token, c.id, bucket)
	hello := HelloPayload{
		SessionID:  c.id,
		TimeBucket: bucket,
		AuthDigest: digest,
		Mode:       c.mode,
		UpMbps:     c.upMbps,
		DownMbps:   c.downMbps,
	}
	// Zero-Extra-RTT Pipelined Binary Hello (no HTTP POST/200 OK round-trip!).
	helloPad := 32 + RandIntn(97)
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := WriteFrame(conn, &Frame{
		Version: Version2,
		Type:    TypeHello,
		Flags:   FlagPadded,
		Payload: WrapPaddedPayload(EncodeHello(hello), helloPad),
	}); err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	br := bufio.NewReaderSize(conn, 128*1024)
	c.attachLane(newLane(laneTLS, &bufferedConn{Conn: conn, br: br}, nil, nil))
	return nil
}

func applyWhyUDPCongestion(qconn quic.Connection, mbps uint32, onLoss func(float64)) {
	if qconn == nil {
		return
	}
	const initMSS = congestion.ByteCount(1252)
	ccEnv := strings.ToLower(strings.TrimSpace(os.Getenv("WHYNET_CC")))
	if ccEnv == "brutal" && mbps > 0 {
		rate := mbps
		if rate > 300 {
			rate = 300
		}
		bps := uint64(rate) * 125_000
		if bps < 65536 {
			bps = 65536
		}
		qconn.SetCongestionControl(hycong.NewBrutalSender(bps, false, nil))
		return
	}
	if ccEnv == "bbr3" {
		sender := whybbr.NewBbrSender(whybbr.DefaultClock{TimeFunc: time.Now}, initMSS, 32)
		if cacheKey := whybbr.KeyFromAddr(qconn.RemoteAddr()); cacheKey != "" {
			if hint, ok := whybbr.DefaultPathCache.Lookup(cacheKey); ok {
				sender.SetResumeHint(hint)
			}
			sender.SetHintCallback(func(h whybbr.ResumeHint) {
				whybbr.DefaultPathCache.Store(cacheKey, h)
			})
		}
		if onLoss != nil {
			sender.SetLossCallback(onLoss)
		}
		qconn.SetCongestionControl(sender)
		return
	}
	// Default: proven QUICHE BBR (bbr2 standard — flat 5G throughput & low jitter on both upload & download).
	qconn.SetCongestionControl(bbr2.NewBbrSender(bbr2.DefaultClock{TimeFunc: time.Now}, initMSS, 32))
}

func (c *hybridClient) dialUDP(ctx context.Context) error {
	return c.dialUDPWithSession(ctx, c.id, true)
}

func (c *hybridClient) dialUDPSecondary(ctx context.Context) error {
	sid, err := NewSessionID()
	if err != nil {
		return err
	}
	return c.dialUDPWithSession(ctx, sid, false)
}

func (c *hybridClient) dialUDPWithSession(ctx context.Context, sessID [SessionIDSize]byte, isPrimary bool) error {
	openUDP := func(dctx context.Context) (net.PacketConn, net.Addr, error) {
		udpConn, err := c.dialer.DialContext(dctx, N.NetworkUDP, c.udpServer)
		if err != nil {
			return nil, nil, err
		}
		return singbufio.NewUnbindPacketConn(udpConn), udpConn.RemoteAddr(), nil
	}
	// Default: direct 0ms QUIC Initial (zero startup RTT penalty & zero 3-port probe fingerprint).
	// Opt-in multi-port ECMP racing via WHYNET_ECMP=3.
	numPaths := 1
	if isPrimary && (strings.TrimSpace(os.Getenv("WHYNET_ECMP")) == "3" || strings.EqualFold(strings.TrimSpace(os.Getenv("WHYNET_ECMP")), "true")) {
		numPaths = DefaultECMPProbePaths
		if whynetLowMemory() {
			numPaths = 2
		}
	}
	basePktConn, stealthPktConn, remoteAddr, ecmpRTT, err := SelectBestECMPUDP(ctx, numPaths, c.token, openUDP)
	if err != nil {
		return err
	}
	// Apply any cached safe outer wire ceiling (0ms blackhole bypass on reconnect).
	cachedSafeWire, hasCachedWire := DefaultMTUPathCache.Lookup(remoteAddr.String())
	if hasCachedWire && cachedSafeWire > 0 {
		SetStealthMaxSafeWire(stealthPktConn, cachedSafeWire)
		SendMTUHint(stealthPktConn, remoteAddr, cachedSafeWire)
	}
	// Expand Android kernel UDP SO_RCVBUF/SO_SNDBUF via common.Cast unwrap so high-BDP
	// download bursts do not overflow Android's tiny default 208KB UDP socket buffer!
	if sb, ok := stealthPktConn.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}); ok {
		_ = sb.SetReadBuffer(whynetSockBufBytes())
		_ = sb.SetWriteBuffer(whynetSockBufBytes())
	}

	// WhyUDP: ZERO custom ALPN strings ("h3" only).
	// Start at 1252B (fits every 4G/5G/PPPoE MTU in 0ms) and let RFC 8899 DPLPMTUD ramp
	// cleanly up to 1432B inner / 1451B outer (capped by StealthPacketConn guard)!
	quicSNI := c.sni
	if quicSNI == "" {
		quicSNI = "localhost"
	}
	tlsConf := BuildClientTLSConfig(quicSNI, c.insecure || c.sni == "", c.pinSHA256, []string{"h3"})
	qcfg := &quic.Config{
		HandshakeIdleTimeout:           8 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialPacketSize:              1252,
		DisablePathMTUDiscovery:        false,
		MaxIncomingStreams:             1024,
		InitialStreamReceiveWindow:     uint64(whynetQUICStreamWindow()),
		MaxStreamReceiveWindow:         uint64(whynetQUICStreamWindow() * 4),
		InitialConnectionReceiveWindow: uint64(whynetQUICConnWindow()),
		MaxConnectionReceiveWindow:     uint64(whynetQUICConnWindow() * 4),
		EnableDatagrams:                true,
	}
	dialCtx := ctx
	var cancelFirst context.CancelFunc
	if !hasCachedWire {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) >= 5*time.Second {
			dialCtx, cancelFirst = context.WithTimeout(ctx, 4*time.Second)
		}
	}
	dialT0 := time.Now()
	qconn, err := quic.Dial(dialCtx, stealthPktConn, remoteAddr, tlsConf, qcfg)
	if cancelFirst != nil {
		cancelFirst()
	}
	if err != nil && ctx.Err() == nil && !hasCachedWire {
		probeRTT := ecmpRTT
		if probeRTT <= 0 {
			probeRTT = 150 * time.Millisecond
		}
		if safeWire, ok := ProbeSafeWireSize(ctx, stealthPktConn, remoteAddr, DialBlackholeSizeSteps, probeRTT, true); ok && safeWire < MaxStealthUDPPacketSize {
			DefaultMTUPathCache.Store(remoteAddr.String(), safeWire)
			SetStealthMaxSafeWire(stealthPktConn, safeWire)
			SendMTUHint(stealthPktConn, remoteAddr, safeWire)
			dialT0 = time.Now()
			qconn, err = quic.Dial(ctx, stealthPktConn, remoteAddr, tlsConf, qcfg)
		}
	}
	if err != nil {
		_ = stealthPktConn.Close()
		return err
	}
	handshakeRTT := time.Since(dialT0)
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		_ = stealthPktConn.Close()
		return err
	}
	bucket := CurrentAuthBucket(time.Now())
	digest := AuthDigest(c.token, sessID, bucket)
	hello := HelloPayload{
		SessionID:  sessID,
		TimeBucket: bucket,
		AuthDigest: digest,
		Mode:       c.mode,
		UpMbps:     c.upMbps,
		DownMbps:   c.downMbps,
	}
	helloFlags := uint8(FlagPadded)
	if os.Getenv("WHYNET_FEC") == "1" || strings.EqualFold(strings.TrimSpace(os.Getenv("WHYNET_CC")), "bbr3") {
		helloFlags |= FlagDatagramFEC | FlagPacketFEC
	}
	helloPad := 32 + RandIntn(97)
	_ = stream.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := WriteFrame(stream, &Frame{
		Version: Version2,
		Type:    TypeHello,
		Flags:   helloFlags,
		Payload: WrapPaddedPayload(EncodeHello(hello), helloPad),
	}); err != nil {
		_ = qconn.CloseWithError(0, "")
		_ = stealthPktConn.Close()
		return err
	}
	_ = stream.SetWriteDeadline(time.Time{})

	// Pipelined 0-Extra-RTT WhyUDP: attach lane immediately after writing TypeHello on Stream 0!
	// TypeHelloAck is processed asynchronously in readLoop (saving 1 full RTT on cold connect).
	l := newLane(laneUDP, stream, qconn, stealthPktConn)
	l.recordRTT(handshakeRTT)
	_ = basePktConn // closed transitively by stealthPktConn.Close()
	l.stealthPC = stealthPktConn
	applyWhyUDPCongestion(qconn, c.upMbps, l.setLossRate)
	if isPrimary {
		c.attachLane(l)
	} else {
		c.attachSecondaryUDPLane(l)
	}
	return nil
}

func (c *hybridClient) attachSecondaryUDPLane(l *lane) {
	if c.closed.Load() {
		_ = l.close()
		return
	}
	var evicted *lane
	c.laneMu.Lock()
	alive := c.udpLanes[:0]
	for _, existing := range c.udpLanes {
		if existing.isHealthy() && existing != l {
			alive = append(alive, existing)
		}
	}
	alive = append(alive, l)
	if len(alive) > c.maxUDPLanes() {
		evicted = alive[0]
		alive = alive[1:]
	}
	c.udpLanes = alive
	c.laneMu.Unlock()
	if evicted != nil && evicted != l && evicted != c.udpLane {
		_ = evicted.close()
	}
	go c.readLoop(l)
}

func (c *hybridClient) attachLane(l *lane) {
	if c.closed.Load() {
		_ = l.close()
		return
	}
	var evicted *lane
	c.laneMu.Lock()
	if l.kind == laneTLS {
		alive := c.tlsLanes[:0]
		for _, existing := range c.tlsLanes {
			if existing.isHealthy() && existing != l {
				alive = append(alive, existing)
			}
		}
		alive = append(alive, l)
		if len(alive) > MaxTLSPoolSize {
			evicted = alive[0]
			alive = alive[1:]
		}
		c.tlsLanes = alive
	} else {
		evicted = c.udpLane
		c.udpLane = l
		alive := c.udpLanes[:0]
		for _, existing := range c.udpLanes {
			if existing.isHealthy() && existing != evicted && existing != l {
				alive = append(alive, existing)
			}
		}
		alive = append([]*lane{l}, alive...)
		if len(alive) > c.maxUDPLanes() {
			alive = alive[:c.maxUDPLanes()]
		}
		c.udpLanes = alive
	}
	c.laneMu.Unlock()
	if evicted != nil && evicted != l {
		_ = evicted.close()
	}
	go c.readLoop(l)
	if l.quicConn != nil {
		go c.datagramLoop(l)
	}
}

func (c *hybridClient) probeLoop() {
	sendPing := func(silentTimeout, minIdle time.Duration) {
		c.laneMu.RLock()
		tlsCopy := make([]*lane, len(c.tlsLanes))
		copy(tlsCopy, c.tlsLanes)
		ul := c.udpLane
		c.laneMu.RUnlock()

		// Always shrink extra WhyTLS pool lanes (>1) after 35s of zero stream activity
		// (even while WhyUDP is busy), keeping strictly 1 silent warm standby WhyTLS lane.
		if len(tlsCopy) > 1 {
			for i := 1; i < len(tlsCopy); i++ {
				if tlsCopy[i].isHealthy() && tlsCopy[i].activeStreams.Load() == 0 && tlsCopy[i].dataIdleDuration() > 35*time.Second {
					_ = tlsCopy[i].close()
				}
			}
		}

		all := append(tlsCopy, ul)
		for _, l := range all {
			if !l.isHealthy() {
				continue
			}
			// WhyUDP native QUIC lanes rely on quic-go's transport-level KeepAlivePeriod (15s)
			// & MaxIdleTimeout (45s), which track BOTH upload & download ACKs natively and
			// NEVER falsely kill an active 10s upload speedtest!
			if l.kind == laneUDP && l.quicConn != nil {
				continue
			}
			idle := l.idleDuration()
			if idle > silentTimeout {
				_ = l.close()
				continue
			}
			if minIdle > 0 && idle < minIdle {
				continue
			}
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
			padLen := 24 + RandIntn(73)
			ping := &Frame{
				Version: Version2,
				Type:    TypePing,
				Flags:   FlagHighPrio | FlagPadded,
				Payload: WrapPaddedPayload(ts[:], padLen),
			}
			if err := l.writeFrame(ping); err != nil {
				_ = l.close()
			}
		}
	}

	initWait := time.Duration(100+RandIntn(300)) * time.Millisecond
	t := time.NewTimer(initWait)
	select {
	case <-c.ctx.Done():
		t.Stop()
		return
	case <-t.C:
	}
	sendPing(10*time.Second, 0)

	for {
		c.streamMu.RLock()
		active := len(c.streams) + int(c.activeNative.Load()) > 0
		c.streamMu.RUnlock()

		var nextWait, minIdle, silentTimeout time.Duration
		if active {
			nextWait = time.Duration(4000+RandIntn(3000)) * time.Millisecond
			minIdle = 4 * time.Second
			silentTimeout = 12 * time.Second
		} else {
			nextWait = time.Duration(8000+RandIntn(8000)) * time.Millisecond
			minIdle = 7 * time.Second
			silentTimeout = 28 * time.Second
		}
		timer := time.NewTimer(nextWait)
		select {
		case <-c.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			sendPing(silentTimeout, minIdle)
		}
	}
}

func (c *hybridClient) sendFrame(f *Frame, _ bool) error {
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	c.laneMu.RLock()
	tl := c.pickBestTLSLaneLocked()
	ul := c.udpLane
	c.laneMu.RUnlock()

	tlsOK := tl.isHealthy()
	udpOK := ul.isHealthy()
	if !tlsOK && !udpOK {
		return errors.New("whynet: no healthy transport lane")
	}
	if c.mode == ModeTLS {
		if !tlsOK {
			return errors.New("whynet: whytls lane unavailable")
		}
		p := c.pickStreamOrPoolLane(tl, nil, f.StreamID)
		if err := p.writeFrame(f); err == nil {
			return nil
		}
		c.laneMu.RLock()
		alt := c.pickBestTLSLaneLocked()
		c.laneMu.RUnlock()
		if alt.isHealthy() && alt != p {
			return alt.writeFrame(f)
		}
		return errors.New("whynet: whytls write failed")
	}
	if c.mode == ModeUDP {
		if udpOK {
			if err := ul.writeFrame(f); err == nil {
				return nil
			}
		}
		if tlsOK {
			return tl.writeFrame(f)
		}
		return errors.New("whynet: udp/whytls lanes unavailable")
	}
	if tlsOK && !udpOK {
		p := c.pickStreamOrPoolLane(tl, nil, f.StreamID)
		if err := p.writeFrame(f); err == nil {
			return nil
		}
		c.laneMu.RLock()
		alt := c.pickBestTLSLaneLocked()
		c.laneMu.RUnlock()
		if alt.isHealthy() && alt != p {
			return alt.writeFrame(f)
		}
		return errors.New("whynet: whytls fallback write failed")
	}
	if udpOK && !tlsOK {
		return ul.writeFrame(f)
	}

	if c.mode == ModeRace {
		p, s := ul, tl
		if tl.score() < ul.score() {
			p, s = tl, ul
		}
		err1 := p.writeFrame(f)
		dup := *f
		dup.Flags |= FlagDup
		err2 := s.writeFrame(&dup)
		if err1 == nil || err2 == nil {
			return nil
		}
		return err1
	}

	// Smart Primary / Warm-Standby across WhyTLS Pool + WhyUDP with instant failover!
	p, s := c.pickHybridLanes(tl, ul, f.StreamID)
	if err := p.writeFrame(f); err == nil {
		return nil
	}
	if s.isHealthy() {
		return s.writeFrame(f)
	}
	return errors.New("whynet: failover write failed")
}

func (c *hybridClient) pickStreamOrPoolLane(tl, ul *lane, streamID uint32) *lane {
	if streamID != 0 {
		c.streamMu.RLock()
		st := c.streams[streamID]
		c.streamMu.RUnlock()
		if st != nil {
			if bound := st.lanePtr.Load(); bound.isHealthy() {
				if ul == nil && bound.kind == laneTLS {
					return bound
				}
				if ul != nil {
					return bound
				}
			}
			chosen := tl
			if chosen == nil {
				chosen = ul
			}
			if chosen != nil {
				st.bindLane(chosen)
			}
			return chosen
		}
	}
	if tl != nil {
		return tl
	}
	return ul
}

func (c *hybridClient) pickHybridLanes(tl, ul *lane, streamID uint32) (p, s *lane) {
	if streamID != 0 {
		c.streamMu.RLock()
		st := c.streams[streamID]
		c.streamMu.RUnlock()
		if st != nil {
			if bound := st.lanePtr.Load(); bound.isHealthy() {
				if bound.kind == laneUDP {
					return bound, tl
				}
				return bound, ul
			}
			p, s = c.pickWeightedLane(tl, ul)
			st.bindLane(p)
			return p, s
		}
	}
	return c.pickWeightedLane(tl, ul)
}

func (c *hybridClient) pickWeightedLane(tl, ul *lane) (p, s *lane) {
	tScore, uScore := tl.score(), ul.score()
	if uScore > tScore*1.8 {
		return tl, ul
	}
	if tScore > uScore*1.8 {
		return ul, tl
	}
	udpWeight := int((tScore / (tScore + uScore)) * 100.0)
	if udpWeight < 20 {
		udpWeight = 20
	} else if udpWeight > 80 {
		udpWeight = 80
	}
	if int(c.stripeCounter.Add(1)%100) < udpWeight {
		return ul, tl
	}
	return tl, ul
}

func (c *hybridClient) sendUDP(assocID uint32, targetAddr string, payload []byte) error {
	packed, err := EncodeUDPPacket(assocID, targetAddr, payload)
	if err != nil {
		return err
	}
	if c.mode != ModeTLS && len(packed) <= MaxQUICDatagramPayload {
		c.laneMu.RLock()
		ul := c.udpLane
		c.laneMu.RUnlock()
		if ul != nil && ul.quicConn != nil && ul.isHealthy() {
			var derr error
			if enc := ul.fecEnc.Load(); enc != nil {
				derr = enc.Send(packed)
			} else {
				derr = ul.quicConn.SendDatagram(packed)
			}
			if derr == nil {
				return nil
			}
		}
	}
	return c.sendFrame(&Frame{Version: Version2, Type: TypeUDPData, Flags: FlagHighPrio, Payload: packed}, false)
}

func (c *hybridClient) readLoop(l *lane) {
	defer func() {
		_ = l.close()
		c.laneMu.Lock()
		if l.kind == laneTLS {
			alive := c.tlsLanes[:0]
			for _, existing := range c.tlsLanes {
				if existing != l && existing.isHealthy() {
					alive = append(alive, existing)
				}
			}
			c.tlsLanes = alive
		} else if l.kind == laneUDP {
			if c.udpLane == l {
				c.udpLane = nil
			}
			alive := c.udpLanes[:0]
			for _, existing := range c.udpLanes {
				if existing != l && existing.isHealthy() {
					alive = append(alive, existing)
				}
			}
			c.udpLanes = alive
		}
		anyLeft := c.udpLane.isHealthy() || len(c.udpLanes) > 0 || len(c.tlsLanes) > 0
		c.laneMu.Unlock()
		if !anyLeft {
			c.streamMu.Lock()
			for id, st := range c.streams {
				st.closeLocal(errSessionBroken)
				delete(c.streams, id)
			}
			c.streamMu.Unlock()
		}
		c.signalRedial(l.kind)
	}()
	for {
		f, err := ReadFrame(l.rwc)
		if err != nil {
			return
		}
		l.touchRx()
		switch f.Type {
		case TypeHelloAck:
			if f.Flags&FlagDatagramFEC != 0 {
				l.enableDatagramFEC(true)
			}
			if f.Flags&FlagPacketFEC != 0 && l.stealthPC != nil {
				SetStealthPacketFEC(l.stealthPC, true)
			}
			continue
		case TypePing:
			padLen := 24 + RandIntn(73)
			_ = l.writeFrame(&Frame{
				Version: Version2,
				Type:    TypePong,
				Flags:   FlagHighPrio | FlagPadded,
				Payload: WrapPaddedPayload(f.Payload, padLen),
			})
		case TypePad:
			continue
		case TypePong:
			if len(f.Payload) == 8 {
				sent := int64(binary.BigEndian.Uint64(f.Payload))
				l.recordRTT(time.Duration(time.Now().UnixNano() - sent))
				if l.kind == laneUDP {
					c.laneMu.RLock()
					tl := c.pickBestTLSLaneLocked()
					c.laneMu.RUnlock()
					l.updateMeltState(tl)
				}
			}
		case TypeOpenAck:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				var ackErr error
				if len(f.Payload) == 0 || f.Payload[0] != 0 {
					msg := "open failed"
					if len(f.Payload) > 1 {
						msg = string(f.Payload[1:])
					}
					ackErr = &remoteOpenError{msg: msg}
				}
				st.deliverAck(ackErr)
				if ackErr != nil {
					// 0-RTT EarlyConn: propagate async remote dial errors directly to Read/Write!
					st.closeLocal(ackErr)
					c.removeStream(f.StreamID)
				}
			}
		case TypeData:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				if err := st.rb.Push(f.Seq, f.Payload); errors.Is(err, ErrReorderOverflow) {
					st.closeLocal(err)
					c.removeStream(f.StreamID)
				}
			}
		case TypeFin:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				st.rb.PushFin(f.Seq)
			}
		case TypeRst:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				st.closeLocal(io.ErrUnexpectedEOF)
				c.removeStream(f.StreamID)
			}
		case TypeUDPData:
			c.deliverUDP(f.Payload)
		}
	}
}

func (c *hybridClient) datagramLoop(l *lane) {
	for {
		b, err := l.quicConn.ReceiveDatagram(c.ctx)
		if err != nil {
			return
		}
		if dec := l.fecDec.Load(); dec != nil {
			for _, decoded := range dec.Decode(b) {
				c.deliverUDP(decoded)
			}
		} else if IsDatagramFECPacket(b) {
			l.fecMu.Lock()
			dec := l.fecDec.Load()
			if dec == nil {
				dec = NewDatagramFECDecoder()
				l.fecDec.Store(dec)
			}
			l.fecMu.Unlock()
			for _, decoded := range dec.Decode(b) {
				c.deliverUDP(decoded)
			}
		} else {
			c.deliverUDP(b)
		}
	}
}

func (c *hybridClient) deliverUDP(raw []byte) {
	assocID, addr, data, err := DecodeUDPPacket(raw)
	if err != nil {
		return
	}
	c.udpMu.RLock()
	pc := c.udpAssocs[assocID]
	c.udpMu.RUnlock()
	if pc != nil {
		pc.enqueue(addr, data)
	}
}

var errSessionBroken = errors.New("whynet session disconnected")

type remoteOpenError struct {
	msg string
}

func (e *remoteOpenError) Error() string { return e.msg }

func (c *hybridClient) openVisionTCP(ctx context.Context, targetAddr string, allowColdDial bool) (net.Conn, error) {
	conn := c.vision.Acquire()
	if conn == nil {
		if !allowColdDial {
			return nil, errors.New("whynet vision pool empty")
		}
		var err error
		conn, err = c.dialRawWhyTLS(ctx)
		if err != nil {
			return nil, err
		}
	}
	// Replenish pre-warmed WhyTLS-Vision standby pool asynchronously so next stream is 0-RTT!
	if !whynetLowMemory() && c.activeVision.Load() < 8 {
		c.vision.Prewarm(c.ctx, 4)
	}
	c.activeVision.Add(1)
	return NewClientVisionConn(
		conn,
		targetAddr,
		func(n uint64) { c.visionBytes.Add(n) },
		func() { c.activeVision.Add(-1) },
	), nil
}

func (c *hybridClient) openTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	if c.mode != ModeRace {
		c.laneMu.RLock()
		tl := c.pickBestTLSLaneLocked()
		ul := c.pickBestUDPLaneLocked()
		c.laneMu.RUnlock()

		tlsOK := tl.isHealthy()
		udpOK := ul.isHealthy() && ul.quicConn != nil
		visionReady := c.vision != nil && c.vision.Len() > 0

		if !tlsOK && !udpOK && !visionReady {
			return nil, errSessionBroken
		}

		// Strict WhyTLS mode or WhyUDP unavailable -> 0-RTT WhyTLS-Vision direct zero-framing!
		if c.mode == ModeTLS || !udpOK {
			if conn, err := c.openVisionTCP(ctx, targetAddr, true); err == nil {
				return conn, nil
			}
			if tlsOK {
				return c.openFramedTCP(ctx, targetAddr)
			}
			return nil, errSessionBroken
		}

		// Strict WhyUDP mode -> load-balance across 2x WhyUDP QUIC connections (+ Vision failover).
		if c.mode == ModeUDP {
			conn, err := c.openNativeQUICStream(ctx, ul, targetAddr)
			if err == nil {
				return conn, nil
			}
			var remErr *remoteOpenError
			if errors.As(err, &remErr) || ctx.Err() != nil {
				return nil, err
			}
			return c.openVisionTCP(ctx, targetAddr, true)
		}

		// ModeHybrid (v4.1 RTT-Aware Smart Dual-Plane Engine):
		//   - Low-RTT clean links (minRTT < 65ms, e.g. LAN/Macau/HK/SG/JP): Linux kernel TCP BBR
		//     + hardware TSO/GRO + 100% raw zero-framing WhyTLS-Vision beats Go user-space QUIC
		//     by +30~40% throughput and -4ms ping -> promote WhyTLS-Vision to Primary (equals or
		//     beats AnyTLS!), while WhyUDP stays live for UDP datagrams & TCP-block failover!
		//   - High-RTT cross-border links (minRTT >= 65ms, e.g. 140ms AWS Sydney): 1x WhyUDP is
		//     Primary for 1-2 flows, bursting extra concurrent streams onto <=4 pre-warmed 0-RTT
		//     WhyTLS-Vision TCP BBR lanes for full dual-core hybrid acceleration!
		//   - Automatic failover to 0-RTT WhyTLS-Vision if UDP is blocked, fails, or melts.
		// ModeBond (Opt-in — Aggressive UDP+TCP Bonding up to 6 Vision lanes for dual-policer ISPs).
		useVision := false
		allowColdVision := false
		udpMinRTT := time.Duration(ul.minRttNs.Load())
		if ul.isMelted(tl) && (visionReady || tlsOK) {
			useVision = true
		} else if c.mode == ModeHybrid && udpMinRTT > 0 && udpMinRTT < 65*time.Millisecond {
			// Low-RTT turbo path: direct 0-RTT WhyTLS-Vision TCP BBR primary (with instant UDP fallback).
			useVision = true
			allowColdVision = true
		} else if c.mode == ModeHybrid && !whynetLowMemory() {
			activeUDP := int(c.activeNative.Load())
			activeVis := int(c.activeVision.Load())
			if activeUDP >= 2 && visionReady && activeVis < 4 {
				useVision = true
			} else if activeUDP >= 2 && !visionReady && activeVis < 4 {
				c.vision.Prewarm(c.ctx, 4)
			}
		} else if c.mode == ModeBond {
			activeUDP := int(c.activeNative.Load())
			activeVis := int(c.activeVision.Load())
			if activeUDP >= 1 && visionReady && activeVis < 6 {
				udpRate := c.udpEwmaBps.Load()
				if udpRate < 20_000_000 {
					udpRate = 25_000_000
				}
				visRate := c.visionEwmaBps.Load()
				if visRate < 15_000_000 {
					visRate = 25_000_000
				}
				if visRate/uint64(1+activeVis)*4 >= udpRate/uint64(1+activeUDP)*3 {
					useVision = true
				}
			} else if activeUDP >= 1 && !visionReady && activeVis < 6 {
				c.vision.Prewarm(c.ctx, 2)
			}
		}

		if useVision {
			if conn, err := c.openVisionTCP(ctx, targetAddr, allowColdVision); err == nil {
				return conn, nil
			}
		}

		conn, err := c.openNativeQUICStream(ctx, ul, targetAddr)
		if err == nil {
			return conn, nil
		}
		var remErr *remoteOpenError
		if errors.As(err, &remErr) || ctx.Err() != nil {
			return nil, err
		}
		if vconn, verr := c.openVisionTCP(ctx, targetAddr, true); verr == nil {
			return vconn, nil
		}
		return c.openFramedTCP(ctx, targetAddr)
	}
	return c.openFramedTCP(ctx, targetAddr)
}

func (c *hybridClient) openNativeQUICStream(ctx context.Context, ul *lane, targetAddr string) (net.Conn, error) {
	if ul == nil || ul.quicConn == nil || !ul.isHealthy() {
		return nil, errSessionBroken
	}
	qst, err := ul.quicConn.OpenStream()
	if err != nil {
		qst, err = ul.quicConn.OpenStreamSync(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errSessionBroken, err)
		}
	}
	if ul.idleDuration() > 4*time.Second {
		// Fast mobile handoff (5G <-> Wi-Fi) liveness check without blocking OpenStream.
		go func(l *lane) {
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
			_ = l.writeFrame(&Frame{
				Version: Version2,
				Type:    TypePing,
				Flags:   FlagHighPrio | FlagPadded,
				Payload: WrapPaddedPayload(ts[:], 24+RandIntn(49)),
			})
		}(ul)
	}
	c.activeNative.Add(1)
	ul.activeStreams.Add(1)
	return &nativeQUICConn{
		stream:     qst,
		targetAddr: targetAddr,
		lane:       ul,
		client:     c,
	}, nil
}

// nativeQUICConn implements N.EarlyConn (0-RTT optimistic stream open, matching Hysteria2):
//   - DialContext returns in 0ms without waiting for a cross-border OpenAck RTT.
//   - First Write(p) coalesces [NativeOpenTCP(targetAddr) + p] into ONE single QUIC write.
//   - First Read(p) lazily parses NativeOpenAck (and auto-flushes NativeOpenTCP first if
//     the caller is a server-speaks-first protocol that calls Read before Write).
type nativeQUICConn struct {
	stream     quic.Stream
	targetAddr string
	lane       *lane
	client     *hybridClient

	writeMu sync.Mutex
	reqSent atomic.Bool
	readMu  sync.Mutex
	ackRead bool
	closed  atomic.Bool
}

func (n *nativeQUICConn) NeedHandshake() bool {
	return !n.reqSent.Load()
}

func (n *nativeQUICConn) ensureReqSent() error {
	if n.reqSent.Load() {
		return nil
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	if n.reqSent.Load() {
		return nil
	}
	padLen := 32 + RandIntn(65)
	if err := WriteNativeOpenTCP(n.stream, n.targetAddr, padLen); err != nil {
		return err
	}
	n.reqSent.Store(true)
	return nil
}

func (n *nativeQUICConn) Read(p []byte) (int, error) {
	if !n.ackRead {
		n.readMu.Lock()
		if !n.ackRead {
			if err := n.ensureReqSent(); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			if err := ReadNativeOpenAck(n.stream); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			n.ackRead = true
		}
		n.readMu.Unlock()
	}
	nr, err := n.stream.Read(p)
	if nr > 0 {
		n.client.udpBytes.Add(uint64(nr))
		n.lane.touchRx()
	}
	return nr, err
}

func (n *nativeQUICConn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(n)
	return err
}

func (n *nativeQUICConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	return common.Error(n.Write(buffer.Bytes()))
}

func (n *nativeQUICConn) Write(p []byte) (int, error) {
	if !n.reqSent.Load() {
		n.writeMu.Lock()
		if !n.reqSent.Load() {
			padLen := 32 + RandIntn(65)
			err := WriteNativeOpenTCPWithData(n.stream, n.targetAddr, padLen, p)
			if err == nil {
				n.reqSent.Store(true)
			}
			n.writeMu.Unlock()
			if err != nil {
				return 0, err
			}
			if len(p) > 0 {
				n.client.udpBytes.Add(uint64(len(p)))
			}
			return len(p), nil
		}
		n.writeMu.Unlock()
	}
	nw, err := n.stream.Write(p)
	if nw > 0 {
		n.client.udpBytes.Add(uint64(nw))
	}
	return nw, err
}

func (n *nativeQUICConn) CloseWrite() error {
	return n.stream.Close()
}

func (n *nativeQUICConn) Close() error {
	if n.closed.CompareAndSwap(false, true) {
		n.client.activeNative.Add(-1)
		n.lane.activeStreams.Add(-1)
	}
	n.stream.CancelRead(0)
	return n.stream.Close()
}

func (n *nativeQUICConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (n *nativeQUICConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (n *nativeQUICConn) SetDeadline(t time.Time) error      { return n.stream.SetDeadline(t) }
func (n *nativeQUICConn) SetReadDeadline(t time.Time) error  { return n.stream.SetReadDeadline(t) }
func (n *nativeQUICConn) SetWriteDeadline(t time.Time) error { return n.stream.SetWriteDeadline(t) }

func (c *hybridClient) openFramedTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	c.maybeScaleWhyTLSPool()

	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	id := c.nextStreamID.Add(2) - 2
	st := &hybridStream{
		id:      id,
		client:  c,
		rb:      NewReorderBuffer(),
		nextSeq: 1,
		ackCh:   make(chan error, 1),
	}
	c.streamMu.Lock()
	c.streams[id] = st
	c.streamMu.Unlock()

	// Pin this framed stream directly to the least-loaded healthy WhyTLS TCP BBR lane
	// BEFORE sending TypeOpenTCP so hybrid dual-plane aggregation keeps TCP streams on
	// dedicated 1-to-1 TCP BBR pipes instead of bouncing back onto UDP!
	c.laneMu.RLock()
	tl := c.pickBestTLSLaneLocked()
	c.laneMu.RUnlock()
	if tl.isHealthy() {
		st.bindLane(tl)
	}

	if c.padProfile.ChaffProb > 0 && RandIntn(100) < c.padProfile.ChaffProb {
		chaff := make([]byte, 32+RandIntn(160))
		_ = c.sendFrame(&Frame{
			Version: Version2,
			Type:    TypePad,
			Payload: chaff,
		}, false)
	}

	openPad := c.padProfile.MinPad + RandIntn(129)
	if err := c.sendFrame(&Frame{
		Version:  Version2,
		Type:     TypeOpenTCP,
		Flags:    FlagHighPrio | FlagPadded,
		StreamID: id,
		Payload:  WrapPaddedPayload(enc, openPad),
	}, false); err != nil {
		c.removeStream(id)
		return nil, fmt.Errorf("%w: %v", errSessionBroken, err)
	}

	// 0-RTT Optimistic WhyTLS Stream Open (matching AnyTLS & WhyUDP EarlyConn):
	// Return immediately so ClientHello / HTTP GET pipelines in the same TCP window!
	// If the server fails to dial targetAddr, TypeOpenAck(err) closes st.rb asynchronously.
	return st, nil
}

func (c *hybridClient) listenUDP() net.PacketConn {
	id := c.nextAssocID.Add(1)
	pc := &udpPacketConn{
		id:     id,
		client: c,
		rxCh:   make(chan udpDatagram, 128),
		done:   make(chan struct{}),
	}
	c.udpMu.Lock()
	c.udpAssocs[id] = pc
	c.udpMu.Unlock()
	return pc
}

func (c *hybridClient) removeStream(id uint32) {
	c.streamMu.Lock()
	delete(c.streams, id)
	c.streamMu.Unlock()
}

func (c *hybridClient) close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	c.laneMu.Lock()
	tlsCopy := c.tlsLanes
	ul := c.udpLane
	udpLanesCopy := c.udpLanes
	c.tlsLanes = nil
	c.udpLane = nil
	c.udpLanes = nil
	c.laneMu.Unlock()
	if c.vision != nil {
		c.vision.CloseAll()
	}
	for _, tl := range tlsCopy {
		if tl != nil {
			_ = tl.close()
		}
	}
	if ul != nil {
		_ = ul.close()
	}
	for _, u := range udpLanesCopy {
		if u != nil && u != ul {
			_ = u.close()
		}
	}
	c.streamMu.Lock()
	streamCopy := make([]*hybridStream, 0, len(c.streams))
	for id, st := range c.streams {
		streamCopy = append(streamCopy, st)
		delete(c.streams, id)
	}
	c.streamMu.Unlock()
	for _, st := range streamCopy {
		st.closeLocal(io.ErrClosedPipe)
	}

	// Snapshot and unlock BEFORE calling pc.Close() — pc.Close() acquires c.udpMu,
	// so holding c.udpMu across pc.Close() caused a permanent self-deadlock on disconnect!
	c.udpMu.Lock()
	udpCopy := make([]*udpPacketConn, 0, len(c.udpAssocs))
	for id, pc := range c.udpAssocs {
		udpCopy = append(udpCopy, pc)
		delete(c.udpAssocs, id)
	}
	c.udpMu.Unlock()
	for _, pc := range udpCopy {
		_ = pc.Close()
	}
	return nil
}

type hybridStream struct {
	id         uint32
	client     *hybridClient
	rb         *ReorderBuffer
	writeMu    sync.Mutex
	nextSeq    uint32
	framesSent uint32
	writeDone  bool
	closed     atomic.Bool
	lanePtr    atomic.Pointer[lane]
	ackOnce    sync.Once
	ackCh      chan error
}

func (s *hybridStream) bindLane(l *lane) {
	old := s.lanePtr.Swap(l)
	if old != l {
		now := time.Now().UnixNano()
		if old != nil {
			old.activeStreams.Add(-1)
			old.lastDataNano.Store(now)
		}
		if l != nil {
			l.activeStreams.Add(1)
			l.lastDataNano.Store(now)
		}
	}
}

func (s *hybridStream) deliverAck(err error) {
	s.ackOnce.Do(func() { s.ackCh <- err })
}

func (s *hybridStream) Read(p []byte) (int, error) { return s.rb.Read(p) }

func (s *hybridStream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeDone || s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	prof := s.client.padProfile
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > StreamChunkSize {
			n = StreamChunkSize
		}
		// WhyTLS Dynamic First-Packet Uneven Splitting.
		if s.framesSent == 0 && prof.SplitFirst && n >= 400 && n <= 1500 {
			splitAt := 120 + RandIntn(n-240)
			if splitAt > 80 && splitAt < n-80 {
				n = splitAt
			}
		}

		chunk := p[:n]
		seq := s.nextSeq
		s.nextSeq++
		fIdx := s.framesSent
		s.framesSent++

		flags := byte(0)
		payload := chunk
		// Per-session dynamic Anti-TLS-in-TLS Padding (first StopFrames only; ZERO bulk overhead after!).
		// Covers both ClientHello (~517B) AND ServerHello+Certificate chains (up to ~6KB).
		if fIdx < prof.StopFrames && n >= 80 && n <= 6144 {
			span := prof.MaxPad - prof.MinPad
			if span < 32 {
				span = 32
			}
			padLen := prof.MinPad + RandIntn(span)
			if n > 900 && padLen > 256 {
				padLen = 64 + RandIntn(193)
			}
			payload = WrapPaddedPayload(chunk, padLen)
			flags |= FlagPadded
		}

		if err := s.client.sendFrame(&Frame{
			Version:  Version2,
			Type:     TypeData,
			Flags:    flags,
			StreamID: s.id,
			Seq:      seq,
			Payload:  payload,
		}, false); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (s *hybridStream) CloseWrite() error {
	s.writeMu.Lock()
	if s.writeDone {
		s.writeMu.Unlock()
		return nil
	}
	s.writeDone = true
	finSeq := s.nextSeq
	s.writeMu.Unlock()
	return s.client.sendFrame(&Frame{Version: Version2, Type: TypeFin, Flags: FlagEOF, StreamID: s.id, Seq: finSeq}, false)
}

func (s *hybridStream) closeLocal(err error) {
	if s.closed.CompareAndSwap(false, true) {
		s.bindLane(nil)
	}
	s.rb.CloseWithError(err)
	s.deliverAck(err)
}

func (s *hybridStream) Close() error {
	_ = s.CloseWrite()
	if s.closed.CompareAndSwap(false, true) {
		s.bindLane(nil)
	}
	s.rb.CloseWithError(io.EOF)
	s.client.removeStream(s.id)
	return nil
}

func (s *hybridStream) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *hybridStream) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *hybridStream) SetDeadline(t time.Time) error      { return nil }
func (s *hybridStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *hybridStream) SetWriteDeadline(t time.Time) error { return nil }

type udpDatagram struct {
	addr string
	data []byte
}

type udpPacketConn struct {
	id        uint32
	client    *hybridClient
	rxCh      chan udpDatagram
	done      chan struct{}
	closeOnce sync.Once
	readDL    atomic.Int64
}

func (u *udpPacketConn) enqueue(addr string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case u.rxCh <- udpDatagram{addr: addr, data: cp}:
	default:
	}
}

func (u *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer *time.Timer
	var dlCh <-chan time.Time
	if dl := u.readDL.Load(); dl > 0 {
		wait := time.Until(time.Unix(0, dl))
		if wait <= 0 {
			return 0, nil, osTimeoutErr{}
		}
		timer = time.NewTimer(wait)
		defer timer.Stop()
		dlCh = timer.C
	}
	select {
	case d := <-u.rxCh:
		n := copy(p, d.data)
		ua, err := net.ResolveUDPAddr("udp", d.addr)
		if err != nil {
			return n, &net.UDPAddr{}, nil
		}
		return n, ua, nil
	case <-dlCh:
		return 0, nil, osTimeoutErr{}
	case <-u.done:
		return 0, nil, net.ErrClosed
	}
}

func (u *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := u.client.sendUDP(u.id, addr.String(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *udpPacketConn) Close() error {
	u.closeOnce.Do(func() {
		close(u.done)
		u.client.udpMu.Lock()
		delete(u.client.udpAssocs, u.id)
		u.client.udpMu.Unlock()
	})
	return nil
}

func (u *udpPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (u *udpPacketConn) SetDeadline(t time.Time) error      { return u.SetReadDeadline(t) }
func (u *udpPacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (u *udpPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		u.readDL.Store(0)
	} else {
		u.readDL.Store(t.UnixNano())
	}
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }
