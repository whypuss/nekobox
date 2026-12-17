package whynet

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"
)

const (
	// DefaultECMPProbePaths is the number of ephemeral local UDP source ports raced
	// to pick the cleanest / lowest-RTT ECMP backbone path on connect.
	DefaultECMPProbePaths = 3
	ecmpProbesPerPath     = 2
	ecmpProbeSpacing      = 12 * time.Millisecond
	ecmpMaxWait           = 320 * time.Millisecond
	ecmpFastGrace         = 120 * time.Millisecond
)

// ECMPCandidate holds an opened UDP socket pair returned by an opener callback.
type ECMPCandidate struct {
	BasePC net.PacketConn
	RAddr  net.Addr
}

// SelectBestECMPUDP opens up to numPaths ephemeral UDP sockets via openFn (giving each
// a distinct local source port -> distinct ECMP 5-tuple hash), sends 2 authenticated
// stealth probes per socket, and returns the winning (BasePC, StealthPC, RAddr, minRTT)
// while immediately closing the losing sockets.
//
// Zero multi-flow DPI footprint: only 1 winning socket remains open for QUIC.
// Backwards-compatible: if talking to an older server that doesn't answer 0x00 0x01
// probes within ecmpMaxWait, falls back cleanly to candidate #0 with zero error.
func SelectBestECMPUDP(
	ctx context.Context,
	numPaths int,
	token string,
	openFn func(ctx context.Context) (net.PacketConn, net.Addr, error),
) (net.PacketConn, net.PacketConn, net.Addr, time.Duration, error) {
	if numPaths < 1 {
		numPaths = 1
	}
	if numPaths == 1 {
		pc, raddr, err := openFn(ctx)
		if err != nil {
			return nil, nil, nil, 0, err
		}
		return pc, NewStealthPacketConn(pc, token), raddr, 0, nil
	}

	type cand struct {
		basePC    net.PacketConn
		stealthPC net.PacketConn
		raddr     net.Addr
		replies   int
		minRTT    time.Duration
	}

	cands := make([]cand, 0, numPaths)
	for i := 0; i < numPaths; i++ {
		pc, raddr, err := openFn(ctx)
		if err != nil {
			if i == 0 {
				return nil, nil, nil, 0, err
			}
			break
		}
		cands = append(cands, cand{
			basePC:    pc,
			stealthPC: NewStealthPacketConn(pc, token),
			raddr:     raddr,
		})
	}
	if len(cands) == 1 {
		return cands[0].basePC, cands[0].stealthPC, cands[0].raddr, 0, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, ecmpMaxWait)
	defer cancel()

	var (
		mu         sync.Mutex
		firstReady bool
		wg         sync.WaitGroup
	)
	fastDone := make(chan struct{}, 1)

	for idx := range cands {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := &cands[i]
			var sentTimes [ecmpProbesPerPath]time.Time
			var nonces [ecmpProbesPerPath]uint64

			// Send 2 stealth ECMP probes spaced 12ms apart.
			for p := 0; p < ecmpProbesPerPath; p++ {
				if p > 0 {
					t := time.NewTimer(ecmpProbeSpacing)
					select {
					case <-probeCtx.Done():
						t.Stop()
						return
					case <-t.C:
					}
				}
				now := time.Now()
				sentTimes[p] = now
				nonce := (uint64(i) << 56) | (uint64(p) << 48) | (uint64(now.UnixNano()) & 0x0000FFFFFFFFFFFF)
				nonces[p] = nonce
				padLen := RandIntn(49)
				req := make([]byte, 14+padLen)
				req[0] = StealthCtrlPrefix
				req[1] = StealthCtrlECMPReq
				binary.BigEndian.PutUint64(req[2:10], nonce)
				binary.BigEndian.PutUint32(req[10:14], uint32(CurrentAuthBucket(now)))
				if padLen > 0 {
					fillUniformNoise(req[14:], nonce^uint64(padLen))
				}
				_, _ = c.stealthPC.WriteTo(req, c.raddr)
			}

			// Collect echoes until probeCtx expires or all echoes for this socket arrive.
			buf := make([]byte, 128)
			dl, ok := probeCtx.Deadline()
			if !ok {
				dl = time.Now().Add(ecmpMaxWait)
			}
			_ = c.stealthPC.SetReadDeadline(dl)
			defer func() { _ = c.stealthPC.SetReadDeadline(time.Time{}) }()

			got := 0
			var seen [ecmpProbesPerPath]bool
			var best time.Duration
			for got < ecmpProbesPerPath {
				n, _, err := c.stealthPC.ReadFrom(buf)
				if err != nil {
					break
				}
				if n < 10 || buf[0] != StealthCtrlPrefix || buf[1] != StealthCtrlECMPReply {
					continue
				}
				echo := binary.BigEndian.Uint64(buf[2:10])
				for p := 0; p < ecmpProbesPerPath; p++ {
					if !seen[p] && nonces[p] == echo {
						seen[p] = true
						got++
						rtt := time.Since(sentTimes[p])
						if rtt <= 0 {
							rtt = time.Microsecond
						}
						if best == 0 || rtt < best {
							best = rtt
						}
						break
					}
				}
			}

			if got > 0 {
				mu.Lock()
				c.replies = got
				c.minRTT = best
				if got == ecmpProbesPerPath && !firstReady {
					firstReady = true
					select {
					case fastDone <- struct{}{}:
					default:
					}
				}
				mu.Unlock()
			}
		}(idx)
	}

	// Once the fastest path receives all replies, give sibling paths up to ecmpFastGrace
	// (120ms) to finish reporting, then short-circuit so slow/dead paths never delay connect.
	doneAll := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneAll)
	}()

	select {
	case <-doneAll:
	case <-fastDone:
		grace := time.NewTimer(ecmpFastGrace)
		select {
		case <-doneAll:
			grace.Stop()
		case <-grace.C:
			cancel()
			for i := range cands {
				_ = cands[i].stealthPC.SetReadDeadline(time.Now())
			}
			<-doneAll
		case <-ctx.Done():
			grace.Stop()
			cancel()
			for i := range cands {
				_ = cands[i].stealthPC.SetReadDeadline(time.Now())
			}
			<-doneAll
		}
	case <-probeCtx.Done():
		for i := range cands {
			_ = cands[i].stealthPC.SetReadDeadline(time.Now())
		}
		<-doneAll
	}

	// Pick winner: highest reply count first, then lowest minRTT.
	bestIdx := 0
	for i := 1; i < len(cands); i++ {
		if cands[i].replies > cands[bestIdx].replies {
			bestIdx = i
		} else if cands[i].replies == cands[bestIdx].replies && cands[i].replies > 0 {
			if cands[bestIdx].minRTT == 0 || (cands[i].minRTT > 0 && cands[i].minRTT < cands[bestIdx].minRTT) {
				bestIdx = i
			}
		}
	}

	// Close losing sockets immediately; clear deadline on winner.
	for i := range cands {
		if i != bestIdx {
			_ = cands[i].basePC.Close()
		}
	}
	_ = cands[bestIdx].stealthPC.SetReadDeadline(time.Time{})
	return cands[bestIdx].basePC, cands[bestIdx].stealthPC, cands[bestIdx].raddr, cands[bestIdx].minRTT, nil
}
