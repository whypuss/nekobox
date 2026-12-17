package whybbr

// src from https://github.com/google/quiche/blob/e7872fc9e12bb1d46a118949c3d4da36de58aa44/quiche/quic/core/congestion_control/bbr_sender.cc

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	
)

// BbrSender implements BBR congestion control algorithm.  BBR aims to estimate
// the current available Bottleneck Bandwidth and RTT (hence the name), and
// regulates the pacing rate and the size of the congestion window based on
// those signals.
//
// BBR relies on pacing in order to function properly.  Do not use BBR when
// pacing is disabled.
//

const (
	minBps = 65536 // 64 KB/s

	invalidPacketNumber            = -1
	initialCongestionWindowPackets = 32
	minCongestionWindowPackets     = 4

	// Constants based on TCP defaults.
	// The minimum CWND to ensure delayed acks don't reduce bandwidth measurements.
	// Does not inflate the pacing rate.

	// The gain used for the STARTUP, equal to 2/ln(2).
	defaultHighGain = 2.885
	// The newly derived CWND gain for STARTUP, 2.
	derivedHighCWNDGain = 2.0
)

// WhyNet BBRv3 Smooth 16-RTT Cruise Cycle:
// Replaces BBRv1's violent 8-RTT {1.25, 0.75} (1.04s -40% sawtooth) with gentle
// +15%/-10% probing followed by 14 consecutive flat 1.0x cruise RTTs (~2.0s flat!).
var pacingGain = [...]float64{
	1.20, 0.90,
	1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0,
}

const (
	// The length of the gain cycle.
	gainCycleLength = len(pacingGain)
	// The size of the bandwidth filter window, in round-trips (spans full 16-RTT cycle + 2).
	bandwidthWindowSize = gainCycleLength + 2

	// The time after which the current min_rtt value expires (15s avoids cutting 10-12s speedtests).
	minRttExpiry = 15 * time.Second
	// The minimum time the connection can spend in PROBE_RTT mode.
	probeRttTime = 150 * time.Millisecond
	// If the bandwidth does not increase by the factor of |kStartupGrowthTarget|
	// within |kRoundTripsWithoutGrowthBeforeExitingStartup| rounds, the connection
	// will exit the STARTUP mode.
	startupGrowthTarget                         = 1.25
	roundTripsWithoutGrowthBeforeExitingStartup = int64(3)

	// Flag.
	defaultStartupFullLossCount  = 8
	quicBbr2DefaultLossThreshold = 0.02
)

type bbrMode int

const (
	// Startup phase of the connection.
	bbrModeStartup = iota
	// After achieving the highest possible bandwidth during the startup, lower
	// the pacing rate in order to drain the queue.
	bbrModeDrain
	// Cruising mode.
	bbrModeProbeBw
	// Temporarily slow down sending in order to empty the buffer and measure
	// the real minimum RTT.
	bbrModeProbeRtt
)

// Indicates how the congestion control limits the amount of bytes in flight.
type bbrRecoveryState int

const (
	// Do not limit.
	bbrRecoveryStateNotInRecovery = iota
	// Allow an extra outstanding byte for each byte acknowledged.
	bbrRecoveryStateConservation
	// Allow two extra outstanding bytes for each byte acknowledged (slow
	// start).
	bbrRecoveryStateGrowth
)

type Profile struct {
	name                                string
	highGain                            float64
	highCwndGain                        float64
	congestionWindowGainConstant        float64
	numStartupRtts                      int64
	drainToTarget                       bool
	detectOvershooting                  bool
	bytesLostMultiplier                 uint8
	enableAckAggregationStartup         bool
	expireAckAggregationStartup         bool
	enableOverestimateAvoidance         bool
	reduceExtraAckedOnBandwidthIncrease bool
	maxAckHeightBdpCap                  float64 // if >0, cap MaxAckHeight added to cwnd at cap * BDP
	cruiseMargin                        float64 // if >0, multiply pacing rate in CRUISE (pacingGain==1) by margin
	valid                               bool
}

var (
	ProfileWhyNet = Profile{
		name:                                "whynet",
		highGain:                            defaultHighGain,
		highCwndGain:                        1.85,
		congestionWindowGainConstant:        1.35,
		numStartupRtts:                      3,
		drainToTarget:                       false,
		detectOvershooting:                  false,
		bytesLostMultiplier:                 2,
		enableOverestimateAvoidance:         true,
		reduceExtraAckedOnBandwidthIncrease: true,
		maxAckHeightBdpCap:                  0.15,
		cruiseMargin:                        0.99,
		valid:                               true,
	}
	ProfileConservative = Profile{
		name:                                "conservative",
		highGain:                            2.25,
		highCwndGain:                        1.75,
		congestionWindowGainConstant:        1.75,
		numStartupRtts:                      2,
		drainToTarget:                       true,
		detectOvershooting:                  true,
		bytesLostMultiplier:                 1,
		enableOverestimateAvoidance:         true,
		reduceExtraAckedOnBandwidthIncrease: true,
		valid:                               true,
	}
	ProfileStandard = Profile{
		name:                         "standard",
		highGain:                     defaultHighGain,
		highCwndGain:                 derivedHighCWNDGain,
		congestionWindowGainConstant: 2.0,
		numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
		bytesLostMultiplier:          2,
		valid:                        true,
	}
	ProfileAggressive = Profile{
		name:                         "aggressive",
		highGain:                     3.0,
		highCwndGain:                 2.25,
		congestionWindowGainConstant: 2.5,
		numStartupRtts:               4,
		bytesLostMultiplier:          2,
		enableAckAggregationStartup:  true,
		expireAckAggregationStartup:  true,
		valid:                        true,
	}
)

func NewWhyNetProfile(highGain, highCwndGain, cwndGain, maxAckCap, cruiseMargin float64) Profile {
	return Profile{
		name:                                "whynet",
		highGain:                            highGain,
		highCwndGain:                        highCwndGain,
		congestionWindowGainConstant:        cwndGain,
		numStartupRtts:                      3,
		drainToTarget:                       false,
		detectOvershooting:                  true,
		bytesLostMultiplier:                 2,
		enableOverestimateAvoidance:         true,
		reduceExtraAckedOnBandwidthIncrease: true,
		maxAckHeightBdpCap:                  maxAckCap,
		cruiseMargin:                        cruiseMargin,
		valid:                               true,
	}
}

func (p Profile) Name() string {
	return p.name
}

func (p Profile) String() string {
	return p.name
}

func (p Profile) isValid() bool {
	return p.valid
}

func ParseProfile(profile string) (Profile, error) {
	switch profile {
	case ProfileStandard.name:
		return ProfileStandard, nil
	case ProfileConservative.name:
		return ProfileConservative, nil
	case ProfileAggressive.name:
		return ProfileAggressive, nil
	default:
		return Profile{}, fmt.Errorf("unsupported BBR profile: %s", profile)
	}
}

type bbrSender struct {
	rttStats congestion.RTTStatsProvider
	pacer    *Pacer

	mode bbrMode

	// Bandwidth sampler provides BBR with the bandwidth measurements at
	// individual points.
	sampler *bandwidthSampler

	// The number of the round trips that have occurred during the connection.
	roundTripCount roundTripCount

	// The packet number of the most recently sent packet.
	lastSentPacket congestion.PacketNumber
	// Acknowledgement of any packet after |current_round_trip_end_| will cause
	// the round trip counter to advance.
	currentRoundTripEnd congestion.PacketNumber

	// Number of congestion events with some losses, in the current round.
	numLossEventsInRound uint64

	// Number of total bytes lost in the current round.
	bytesLostInRound congestion.ByteCount

	// The filter that tracks the maximum bandwidth over the multiple recent
	// round-trips.
	maxBandwidth *WindowedFilter[Bandwidth, roundTripCount]

	// Minimum RTT estimate.  Automatically expires within 10 seconds (and
	// triggers PROBE_RTT mode) if no new value is sampled during that period.
	minRtt time.Duration
	// The time at which the current value of |min_rtt_| was assigned.
	minRttTimestamp monotime.Time

	// The maximum allowed number of bytes in flight.
	congestionWindow congestion.ByteCount

	// The initial value of the |congestion_window_|.
	initialCongestionWindow congestion.ByteCount

	// The largest value the |congestion_window_| can achieve.
	maxCongestionWindow congestion.ByteCount

	// The smallest value the |congestion_window_| can achieve.
	minCongestionWindow congestion.ByteCount

	// The BBR profile used by the sender.
	profile Profile

	// The pacing gain applied during the STARTUP phase.
	highGain float64

	// The CWND gain applied during the STARTUP phase.
	highCwndGain float64

	// The pacing gain applied during the DRAIN phase.
	drainGain float64

	// The current pacing rate of the connection.
	pacingRate Bandwidth

	// The gain currently applied to the pacing rate.
	pacingGain float64
	// The gain currently applied to the congestion window.
	congestionWindowGain float64

	// The gain used for the congestion window during PROBE_BW.  Latched from
	// quic_bbr_cwnd_gain flag.
	congestionWindowGainConstant float64
	// The number of RTTs to stay in STARTUP mode.  Defaults to 3.
	numStartupRtts int64

	// Number of round-trips in PROBE_BW mode, used for determining the current
	// pacing gain cycle.
	cycleCurrentOffset int
	// The time at which the last pacing gain cycle was started.
	lastCycleStart monotime.Time

	// Indicates whether the connection has reached the full bandwidth mode.
	isAtFullBandwidth bool
	// Number of rounds during which there was no significant bandwidth increase.
	roundsWithoutBandwidthGain int64
	// The bandwidth compared to which the increase is measured.
	bandwidthAtLastRound Bandwidth

	// Set to true upon exiting quiescence.
	exitingQuiescence bool

	// Time at which PROBE_RTT has to be exited.  Setting it to zero indicates
	// that the time is yet unknown as the number of packets in flight has not
	// reached the required value.
	exitProbeRttAt monotime.Time
	// Indicates whether a round-trip has passed since PROBE_RTT became active.
	probeRttRoundPassed bool

	// Indicates whether the most recent bandwidth sample was marked as
	// app-limited.
	lastSampleIsAppLimited bool
	// Indicates whether any non app-limited samples have been recorded.
	hasNoAppLimitedSample bool

	// Current state of recovery.
	recoveryState bbrRecoveryState
	// Receiving acknowledgement of a packet after |end_recovery_at_| will cause
	// BBR to exit the recovery mode.  A value above zero indicates at least one
	// loss has been detected, so it must not be set back to zero.
	endRecoveryAt congestion.PacketNumber
	// A window used to limit the number of bytes in flight during loss recovery.
	recoveryWindow congestion.ByteCount
	// If true, consider all samples in recovery app-limited.
	isAppLimitedRecovery bool // not used

	// When true, pace at 1.5x and disable packet conservation in STARTUP.
	slowerStartup bool // not used
	// When true, disables packet conservation in STARTUP.
	rateBasedStartup bool // not used

	// When true, add the most recent ack aggregation measurement during STARTUP.
	enableAckAggregationDuringStartup bool
	// When true, expire the windowed ack aggregation values in STARTUP when
	// bandwidth increases more than 25%.
	expireAckAggregationInStartup bool

	// If true, will not exit low gain mode until bytes_in_flight drops below BDP
	// or it's time for high gain mode.
	drainToTarget bool

	// If true, slow down pacing rate in STARTUP when overshooting is detected.
	detectOvershooting bool
	// Bytes lost while detect_overshooting_ is true.
	bytesLostWhileDetectingOvershooting congestion.ByteCount
	// Slow down pacing rate if
	// bytes_lost_while_detecting_overshooting_ *
	// bytes_lost_multiplier_while_detecting_overshooting_ > IW.
	bytesLostMultiplierWhileDetectingOvershooting uint8
	// When overshooting is detected, do not drop pacing_rate_ below this value /
	// min_rtt.
	cwndToCalculateMinPacingRate congestion.ByteCount

	// Max congestion window when adjusting network parameters.
	maxCongestionWindowWithNetworkParametersAdjusted congestion.ByteCount // not used

	// Params.
	maxDatagramSize congestion.ByteCount
	// Recorded on packet sent. equivalent |unacked_packets_->bytes_in_flight()|
	bytesInFlight congestion.ByteCount

	// --- WhyBBRv3.5 Extensions (ProfileWhyNet) ---
	// 1. Hard Policer Overrun Guard & BBRv3 Fast-Climb ProbeUP.
	roundMinRtt            time.Duration
	roundStartTime         monotime.Time
	bytesAckedInRound      congestion.ByteCount
	prevRoundDeliveredRate Bandwidth
	policerLossRounds      int
	bwBeforeProbeUp        Bandwidth
	fastClimbRounds        int

	// 2. Loss Fate Discrimination (distinguishes random channel loss from queue congestion).
	fateDrainAcked  congestion.ByteCount
	fateDrainLost   congestion.ByteCount
	fateCruiseAcked congestion.ByteCount
	fateCruiseLost  congestion.ByteCount
	lossDrain       float64
	lossCruise      float64
	drainFateRuns   int
	cruiseFateRuns  int
	lossCongested   bool

	// 3. RFC 9959 Careful Resume (1-RTT ramp-up using remembered path capacity).
	crState          crPhaseState
	crHint           ResumeHint
	crJumpStart      monotime.Time
	crJumpEnd        monotime.Time
	crSentBytes      congestion.ByteCount
	crAckedBytes     congestion.ByteCount
	crLostBytes      congestion.ByteCount
	crMinRtt         time.Duration
	hintCallback     func(ResumeHint)
	lastHintSaveTime monotime.Time
	lossCallback     func(float64)
}

type crPhaseState uint8

const (
	crOff crPhaseState = iota
	crRecon
	crUnvalidated
	crValidating
	crDone
)

// SetResumeHint arms RFC 9959 Careful Resume using a remembered path hint.
func (b *bbrSender) SetResumeHint(hint ResumeHint) {
	if b.profile.name != "whynet" || hint.Bandwidth <= 0 || hint.MinRtt <= 0 {
		return
	}
	b.crHint = hint
	b.crState = crRecon
}

// SetHintCallback registers a throttled callback invoked in steady state to persist fresh path hints.
func (b *bbrSender) SetHintCallback(fn func(ResumeHint)) {
	b.hintCallback = fn
}

// SetLossCallback registers a callback invoked whenever WhyBBRv3.5 updates its
// verified non-congestion channel random loss estimate (0..1).
func (b *bbrSender) SetLossCallback(fn func(float64)) {
	b.lossCallback = fn
}

// ObservedRandomLoss returns the current verified non-congestion random loss rate (0..1).
// Requires at least 2 independent drained sample buckets (>=128 KiB) so a single noisy
// burst never falsely wakes Tail-Loss Guard or Extreme-Loss Packet FEC on clean 5G links.
func (b *bbrSender) ObservedRandomLoss() float64 {
	if b.lossCongested || b.drainFateRuns < 2 {
		return 0
	}
	return b.lossDrain
}

// SnapshotHint returns the current steady-state bandwidth/RTT/random-loss estimate if mature.
// Requires >= 2 MiB transferred and non-app-limited traffic so small web requests never poison
// the path cache for subsequent bulk downloads.
func (b *bbrSender) SnapshotHint() (ResumeHint, bool) {
	bw := b.bandwidthEstimate()
	if !b.isAtFullBandwidth || b.lastSampleIsAppLimited || bw < 10_000_000*BitsPerSecond || b.minRtt <= 0 {
		return ResumeHint{}, false
	}
	if b.sampler.TotalBytesAcked() < 2<<20 {
		return ResumeHint{}, false
	}
	rl := 0.0
	if !b.lossCongested && b.drainFateRuns > 0 {
		rl = b.lossDrain
	}
	return ResumeHint{
		Bandwidth:  bw,
		MinRtt:     b.minRtt,
		RandomLoss: rl,
		UpdatedAt:  time.Now(),
	}, true
}

var _ congestion.CongestionControlEx = &bbrSender{}

func NewBbrSenderWithProfile(
	initialMaxDatagramSize congestion.ByteCount,
	profile Profile,
) *bbrSender {
	return newBbrSender(
		initialMaxDatagramSize,
		initialCongestionWindowPackets*initialMaxDatagramSize,
		congestion.MaxCongestionWindowPackets*initialMaxDatagramSize,
		profile,
	)
}

func newBbrSender(
	initialMaxDatagramSize,
	initialCongestionWindow,
	initialMaxCongestionWindow congestion.ByteCount,
	profile Profile,
) *bbrSender {
	b := &bbrSender{
		mode:                         bbrModeStartup,
		sampler:                      newBandwidthSampler(roundTripCount(bandwidthWindowSize)),
		lastSentPacket:               invalidPacketNumber,
		currentRoundTripEnd:          invalidPacketNumber,
		maxBandwidth:                 NewWindowedFilter(roundTripCount(bandwidthWindowSize), MaxFilter[Bandwidth]),
		congestionWindow:             initialCongestionWindow,
		initialCongestionWindow:      initialCongestionWindow,
		maxCongestionWindow:          initialMaxCongestionWindow,
		minCongestionWindow:          minCongestionWindowForMaxDatagramSize(initialMaxDatagramSize),
		highGain:                     defaultHighGain,
		highCwndGain:                 defaultHighGain,
		drainGain:                    1.0 / defaultHighGain,
		pacingGain:                   1.0,
		congestionWindowGain:         1.0,
		congestionWindowGainConstant: 2.0,
		numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
		recoveryState:                bbrRecoveryStateNotInRecovery,
		endRecoveryAt:                invalidPacketNumber,
		recoveryWindow:               initialMaxCongestionWindow,
		bytesLostMultiplierWhileDetectingOvershooting:    2,
		cwndToCalculateMinPacingRate:                     initialCongestionWindow,
		maxCongestionWindowWithNetworkParametersAdjusted: initialMaxCongestionWindow,
		maxDatagramSize: initialMaxDatagramSize,
	}
	b.pacer = NewPacer(initialMaxDatagramSize, b.bandwidthForPacer)
	b.applyProfile(profile)

	b.enterStartupMode(monotime.Now())

	return b
}

func minCongestionWindowForMaxDatagramSize(maxDatagramSize congestion.ByteCount) congestion.ByteCount {
	return minCongestionWindowPackets * maxDatagramSize
}

func scaleByteWindowForDatagramSize(window, oldMaxDatagramSize, newMaxDatagramSize congestion.ByteCount) congestion.ByteCount {
	if oldMaxDatagramSize == newMaxDatagramSize {
		return window
	}
	return congestion.ByteCount(uint64(window) * uint64(newMaxDatagramSize) / uint64(oldMaxDatagramSize))
}

func (b *bbrSender) rescalePacketSizedWindows(maxDatagramSize congestion.ByteCount) {
	oldMaxDatagramSize := b.maxDatagramSize
	b.maxDatagramSize = maxDatagramSize
	b.initialCongestionWindow = scaleByteWindowForDatagramSize(b.initialCongestionWindow, oldMaxDatagramSize, maxDatagramSize)
	b.maxCongestionWindow = scaleByteWindowForDatagramSize(b.maxCongestionWindow, oldMaxDatagramSize, maxDatagramSize)
	b.minCongestionWindow = minCongestionWindowForMaxDatagramSize(maxDatagramSize)
	b.cwndToCalculateMinPacingRate = scaleByteWindowForDatagramSize(b.cwndToCalculateMinPacingRate, oldMaxDatagramSize, maxDatagramSize)
	b.maxCongestionWindowWithNetworkParametersAdjusted = scaleByteWindowForDatagramSize(
		b.maxCongestionWindowWithNetworkParametersAdjusted,
		oldMaxDatagramSize,
		maxDatagramSize,
	)
}

func (b *bbrSender) applyProfile(profile Profile) {
	if !profile.isValid() {
		panic(fmt.Sprintf("congestion BUG: invalid BBR profile %q", profile.Name()))
	}
	b.profile = profile
	b.highGain = profile.highGain
	b.highCwndGain = profile.highCwndGain
	if profile.name == "whynet" {
		// Smooth BBRv3 Drain (0.75x instead of BBRv1's 0.35x post-Startup speed collapse!).
		b.drainGain = 0.75
	} else {
		b.drainGain = 1.0 / profile.highGain
	}
	b.congestionWindowGainConstant = profile.congestionWindowGainConstant
	b.numStartupRtts = profile.numStartupRtts
	b.drainToTarget = profile.drainToTarget
	b.detectOvershooting = profile.detectOvershooting
	b.bytesLostMultiplierWhileDetectingOvershooting = profile.bytesLostMultiplier
	b.enableAckAggregationDuringStartup = profile.enableAckAggregationStartup
	b.expireAckAggregationInStartup = profile.expireAckAggregationStartup
	if profile.enableOverestimateAvoidance {
		b.sampler.EnableOverestimateAvoidance()
	}
	b.sampler.SetReduceExtraAckedOnBandwidthIncrease(profile.reduceExtraAckedOnBandwidthIncrease)
}

func (b *bbrSender) SetRTTStatsProvider(provider congestion.RTTStatsProvider) {
	b.rttStats = provider
}

// TimeUntilSend implements the SendAlgorithm interface.
func (b *bbrSender) TimeUntilSend(bytesInFlight congestion.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}

// HasPacingBudget implements the SendAlgorithm interface.
func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

// OnPacketSent implements the SendAlgorithm interface.
func (b *bbrSender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	b.pacer.SentPacket(sentTime, bytes)

	b.lastSentPacket = packetNumber
	b.bytesInFlight = bytesInFlight

	if b.roundStartTime == 0 {
		b.roundStartTime = sentTime
	}

	if bytesInFlight == 0 && b.sampler.IsAppLimited() {
		b.exitingQuiescence = true
	}

	phase := b.currentSendPhase()
	if phase == sendPhaseCR && isRetransmittable {
		b.crSentBytes += bytes
	}

	b.sampler.OnPacketSent(sentTime, packetNumber, bytes, bytesInFlight, isRetransmittable, phase)
}

func (b *bbrSender) currentSendPhase() uint8 {
	if b.profile.name != "whynet" {
		return sendPhaseUncounted
	}
	if b.crState == crUnvalidated {
		return sendPhaseCR
	}
	// Exclude post-Startup bbrModeDrain because its early packets still hit the Startup
	// queue tail; only ProbeBW <1.0x drain and app-limited intervals measure pure channel loss.
	if b.sampler.IsAppLimited() || (b.mode == bbrModeProbeBw && b.pacingGain < 1.0) {
		return sendPhaseDrain
	}
	if b.mode == bbrModeProbeBw && b.pacingGain == 1.0 {
		return sendPhaseCruise
	}
	return sendPhaseUncounted
}

// CanSend implements the SendAlgorithm interface.
func (b *bbrSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

// MaybeExitSlowStart implements the SendAlgorithm interface.
func (b *bbrSender) MaybeExitSlowStart() {
	// Do nothing
}

// OnPacketAcked implements the SendAlgorithm interface.
func (b *bbrSender) OnPacketAcked(number congestion.PacketNumber, ackedBytes, priorInFlight congestion.ByteCount, eventTime monotime.Time) {
	// Do nothing.
}

// OnPacketLost implements the SendAlgorithm interface.
func (b *bbrSender) OnPacketLost(number congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount) {
	// Do nothing.
}

// OnRetransmissionTimeout implements the SendAlgorithm interface.
func (b *bbrSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	// Do nothing.
}

// SetMaxDatagramSize implements the SendAlgorithm interface.
func (b *bbrSender) SetMaxDatagramSize(s congestion.ByteCount) {
	if s < b.maxDatagramSize {
		panic(fmt.Sprintf("congestion BUG: decreased max datagram size from %d to %d", b.maxDatagramSize, s))
	}
	oldMinCongestionWindow := b.minCongestionWindow
	oldInitialCongestionWindow := b.initialCongestionWindow
	b.rescalePacketSizedWindows(s)
	switch b.congestionWindow {
	case oldMinCongestionWindow:
		b.congestionWindow = b.minCongestionWindow
	case oldInitialCongestionWindow:
		b.congestionWindow = b.initialCongestionWindow
	default:
		b.congestionWindow = Min(b.maxCongestionWindow, Max(b.congestionWindow, b.minCongestionWindow))
	}
	b.recoveryWindow = Min(b.maxCongestionWindow, Max(b.recoveryWindow, b.minCongestionWindow))
	b.pacer.SetMaxDatagramSize(s)
}

// InSlowStart implements the SendAlgorithmWithDebugInfos interface.
func (b *bbrSender) InSlowStart() bool {
	return b.mode == bbrModeStartup
}

// InRecovery implements the SendAlgorithmWithDebugInfos interface.
func (b *bbrSender) InRecovery() bool {
	return b.recoveryState != bbrRecoveryStateNotInRecovery
}

// GetCongestionWindow implements the SendAlgorithmWithDebugInfos interface.
func (b *bbrSender) GetCongestionWindow() congestion.ByteCount {
	if b.mode == bbrModeProbeRtt {
		return b.probeRttCongestionWindow()
	}

	if b.InRecovery() {
		return Min(b.congestionWindow, b.recoveryWindow)
	}

	return b.congestionWindow
}

func (b *bbrSender) OnCongestionEvent(number congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount) {
	// Do nothing.
}

func (b *bbrSender) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	totalBytesAckedBefore := b.sampler.TotalBytesAcked()
	totalBytesLostBefore := b.sampler.TotalBytesLost()

	var isRoundStart, minRttExpired bool
	var excessAcked, bytesLost congestion.ByteCount

	// The send state of the largest packet in acked_packets, unless it is
	// empty. If acked_packets is empty, it's the send state of the largest
	// packet in lost_packets.
	var lastPacketSendState sendTimeState

	// Update bytesInFlight
	b.bytesInFlight = priorInFlight
	for _, p := range ackedPackets {
		b.bytesInFlight -= p.BytesAcked
	}
	var eventBytesLost congestion.ByteCount
	for _, p := range lostPackets {
		b.bytesInFlight -= p.BytesLost
		eventBytesLost += p.BytesLost
	}

	if len(ackedPackets) != 0 {
		lastAckedPacket := ackedPackets[len(ackedPackets)-1].PacketNumber
		isRoundStart = b.updateRoundTripCounter(lastAckedPacket)
		b.updateRecoveryState(lastAckedPacket, len(lostPackets) != 0, eventBytesLost, isRoundStart)
	}

	sample := b.sampler.OnCongestionEvent(eventTime,
		ackedPackets, lostPackets, b.maxBandwidth.GetBest(), infBandwidth, b.roundTripCount)
	if sample.lastPacketSendState.isValid {
		b.lastSampleIsAppLimited = sample.lastPacketSendState.isAppLimited
		b.hasNoAppLimitedSample = b.hasNoAppLimitedSample || !b.lastSampleIsAppLimited
	}
	// Avoid updating |max_bandwidth_| if a) this is a loss-only event, or b) all
	// packets in |acked_packets| did not generate valid samples. (e.g. ack of
	// ack-only packets). In both cases, sampler_.total_bytes_acked() will not
	// change.
	if totalBytesAckedBefore != b.sampler.TotalBytesAcked() {
		if !sample.sampleIsAppLimited || sample.sampleMaxBandwidth > b.maxBandwidth.GetBest() {
			b.maxBandwidth.Update(sample.sampleMaxBandwidth, b.roundTripCount)
		}
	}

	if sample.sampleRtt != infRTT {
		minRttExpired = b.maybeUpdateMinRtt(eventTime, sample.sampleRtt)
		if b.roundMinRtt == 0 || sample.sampleRtt < b.roundMinRtt {
			b.roundMinRtt = sample.sampleRtt
		}
	}
	bytesLost = b.sampler.TotalBytesLost() - totalBytesLostBefore
	bytesAcked := b.sampler.TotalBytesAcked() - totalBytesAckedBefore

	excessAcked = sample.extraAcked
	lastPacketSendState = sample.lastPacketSendState

	if len(lostPackets) != 0 {
		b.numLossEventsInRound++
		b.bytesLostInRound += bytesLost
	}
	b.bytesAckedInRound += bytesAcked

	if b.profile.name == "whynet" {
		b.updateLossFate(sample)
		b.advanceCarefulResume(eventTime, sample)
	}

	// Handle logic specific to PROBE_BW mode.
	if b.mode == bbrModeProbeBw {
		b.updateGainCyclePhase(eventTime, priorInFlight, len(lostPackets) != 0)
	}

	// Handle logic specific to STARTUP and DRAIN modes.
	if isRoundStart && !b.isAtFullBandwidth {
		if b.profile.name == "whynet" {
			b.checkStartupHyStartAndPolicer(eventTime)
		}
		if !b.isAtFullBandwidth {
			b.checkIfFullBandwidthReached(&lastPacketSendState)
		}
	}

	b.maybeExitStartupOrDrain(eventTime)

	// Handle logic specific to PROBE_RTT.
	b.maybeEnterOrExitProbeRtt(eventTime, isRoundStart, minRttExpired)

	// After the model is updated, recalculate the pacing rate and congestion
	// window.
	b.calculatePacingRate(bytesLost)
	b.calculateCongestionWindow(bytesAcked, excessAcked)
	b.calculateRecoveryWindow(bytesAcked, bytesLost)

	if b.profile.name == "whynet" && b.hintCallback != nil && b.isAtFullBandwidth {
		if b.lastHintSaveTime == 0 || eventTime.Sub(b.lastHintSaveTime) >= 3*time.Second {
			if h, ok := b.SnapshotHint(); ok {
				b.lastHintSaveTime = eventTime
				b.hintCallback(h)
			}
		}
	}

	if isRoundStart {
		b.numLossEventsInRound = 0
		b.bytesLostInRound = 0
		b.bytesAckedInRound = 0
		b.roundMinRtt = 0
		b.roundStartTime = eventTime
	}
}

func (b *bbrSender) PacingRate() Bandwidth {
	if b.pacingRate == 0 {
		return Bandwidth(b.highGain * float64(
			BandwidthFromDelta(b.initialCongestionWindow, b.getMinRtt())))
	}

	return b.pacingRate
}

// Sets the CWND gain used in STARTUP.  Must be greater than 1.
func (b *bbrSender) setHighCwndGain(highCwndGain float64) {
	b.highCwndGain = highCwndGain
	if b.mode == bbrModeStartup {
		b.congestionWindowGain = highCwndGain
	}
}

// What's the current estimated bandwidth in bytes per second.
func (b *bbrSender) bandwidthEstimate() Bandwidth {
	return b.maxBandwidth.GetBest()
}

func (b *bbrSender) bandwidthForPacer() congestion.ByteCount {
	bps := congestion.ByteCount(float64(b.PacingRate()) / float64(BytesPerSecond))
	if bps < minBps {
		// We need to make sure that the bandwidth value for pacer is never zero,
		// otherwise it will go into an edge case where HasPacingBudget = false
		// but TimeUntilSend is before, causing the quic-go send loop to go crazy and get stuck.
		return minBps
	}
	return bps
}

// Returns the current estimate of the RTT of the connection.  Outside of the
// edge cases, this is minimum RTT.
func (b *bbrSender) getMinRtt() time.Duration {
	if b.minRtt != 0 {
		return b.minRtt
	}
	// min_rtt could be available if the handshake packet gets neutered then
	// gets acknowledged. This could only happen for QUIC crypto where we do not
	// drop keys.
	if b.rttStats == nil {
		return 100 * time.Millisecond
	}
	minRtt := b.rttStats.MinRTT()
	if minRtt == 0 {
		return 100 * time.Millisecond
	} else {
		return minRtt
	}
}

// Computes the target congestion window using the specified gain.
func (b *bbrSender) getTargetCongestionWindow(gain float64) congestion.ByteCount {
	bdp := bdpFromRttAndBandwidth(b.getMinRtt(), b.bandwidthEstimate())
	congestionWindow := congestion.ByteCount(gain * float64(bdp))

	// BDP estimate will be zero if no bandwidth samples are available yet.
	if congestionWindow == 0 {
		congestionWindow = congestion.ByteCount(gain * float64(b.initialCongestionWindow))
	}

	return Max(congestionWindow, b.minCongestionWindow)
}

// The target congestion window during PROBE_RTT.
// BBRv3 keeps 0.5x BDP in flight (never 4 packets / 5KB!) so throughput never drops to 0 Mbps.
func (b *bbrSender) probeRttCongestionWindow() congestion.ByteCount {
	if b.profile.name == "whynet" {
		return Max(b.getTargetCongestionWindow(0.5), b.minCongestionWindow)
	}
	return b.minCongestionWindow
}

func (b *bbrSender) maybeUpdateMinRtt(now monotime.Time, sampleMinRtt time.Duration) bool {
	// Do not expire min_rtt if none was ever available.
	minRttExpired := b.minRtt != 0 && now.After(b.minRttTimestamp.Add(minRttExpiry))
	if minRttExpired || sampleMinRtt < b.minRtt || b.minRtt == 0 {
		b.minRtt = sampleMinRtt
		b.minRttTimestamp = now
	}

	return minRttExpired
}

// Enters the STARTUP mode.
func (b *bbrSender) enterStartupMode(now monotime.Time) {
	b.mode = bbrModeStartup
	// b.maybeTraceStateChange(logging.CongestionStateStartup)
	b.pacingGain = b.highGain
	b.congestionWindowGain = b.highCwndGain
}

// Enters the PROBE_BW mode.
func (b *bbrSender) enterProbeBandwidthMode(now monotime.Time) {
	b.mode = bbrModeProbeBw
	// b.maybeTraceStateChange(logging.CongestionStateProbeBw)
	b.congestionWindowGain = b.congestionWindowGainConstant

	// Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
	// excluded because in that case increased gain and decreased gain would not
	// follow each other.
	b.cycleCurrentOffset = int(rand.Int31n(congestion.PacketsPerConnectionID)) % (gainCycleLength - 1)
	if b.cycleCurrentOffset >= 1 {
		b.cycleCurrentOffset += 1
	}

	b.lastCycleStart = now
	b.pacingGain = pacingGain[b.cycleCurrentOffset]
	if b.cycleCurrentOffset == 0 {
		b.bwBeforeProbeUp = b.bandwidthEstimate()
		b.fastClimbRounds = 0
	}
}

// Updates the round-trip counter if a round-trip has passed.  Returns true if
// the counter has been advanced.
func (b *bbrSender) updateRoundTripCounter(lastAckedPacket congestion.PacketNumber) bool {
	if b.currentRoundTripEnd == invalidPacketNumber || lastAckedPacket > b.currentRoundTripEnd {
		b.roundTripCount++
		b.currentRoundTripEnd = b.lastSentPacket
		return true
	}
	return false
}

// Updates the current gain used in PROBE_BW mode.
func (b *bbrSender) updateGainCyclePhase(now monotime.Time, priorInFlight congestion.ByteCount, hasLosses bool) {
	// In most cases, the cycle is advanced after an RTT passes.
	shouldAdvanceGainCycling := now.After(b.lastCycleStart.Add(b.getMinRtt()))
	// If the pacing gain is above 1.0, the connection is trying to probe the
	// bandwidth by increasing the number of bytes in flight to at least
	// pacing_gain * BDP.  Make sure that it actually reaches the target, as long
	// as there are no losses suggesting that the buffers are not able to hold
	// that much. On ProfileWhyNet, use !InRecovery() so 1-2 packet random 5G
	// micro-drops do not prematurely abort ProbeUP.
	noCongLoss := !hasLosses
	if b.profile.name == "whynet" {
		noCongLoss = !b.InRecovery()
	}
	if b.pacingGain > 1.0 && noCongLoss && priorInFlight < b.getTargetCongestionWindow(b.pacingGain) {
		shouldAdvanceGainCycling = false
	}

	// If pacing gain is below 1.0, the connection is trying to drain the extra
	// queue which could have been incurred by probing prior to it.  If the number
	// of bytes in flight falls down to the estimated BDP value earlier, conclude
	// that the queue has been successfully drained and exit this cycle early.
	if b.pacingGain < 1.0 && b.bytesInFlight <= b.getTargetCongestionWindow(1) {
		shouldAdvanceGainCycling = true
	}

	// BBRv3 Fast-Climb ProbeUP: if bandwidth genuinely grew >= 6% after ProbeUP
	// (including when ProbeUP's ACKs arrive 10-30ms later during Drain/offset 1-3!),
	// immediately re-enter ProbeUP with accelerating gain (1.35x -> 1.60x) instead of
	// sleeping through 14 flat Cruise RTTs (~2.2s)! Once capacity plateaus at ceiling,
	// bwBeforeProbeUp clears at offset 4 and CWND returns cleanly to 1.35x flat Cruise.
	if b.profile.name == "whynet" && b.bwBeforeProbeUp > 0 && b.cycleCurrentOffset <= 3 && !b.InRecovery() && b.fastClimbRounds < 12 {
		curBW := b.bandwidthEstimate()
		if curBW >= Bandwidth(1.06*float64(b.bwBeforeProbeUp)) {
			b.bwBeforeProbeUp = curBW
			b.fastClimbRounds++
			b.cycleCurrentOffset = 0
			b.lastCycleStart = now
			if b.fastClimbRounds >= 2 {
				b.pacingGain = 1.60
			} else {
				b.pacingGain = 1.35
			}
			b.congestionWindowGain = b.pacingGain + 0.25
			return
		}
	}

	if shouldAdvanceGainCycling {
		b.cycleCurrentOffset = (b.cycleCurrentOffset + 1) % gainCycleLength
		b.lastCycleStart = now
		// Stay in low gain mode until the target BDP is hit.
		// Low gain mode will be exited immediately when the target BDP is achieved.
		if b.drainToTarget && b.pacingGain < 1 &&
			pacingGain[b.cycleCurrentOffset] == 1 &&
			b.bytesInFlight > b.getTargetCongestionWindow(1) {
			return
		}
		b.pacingGain = pacingGain[b.cycleCurrentOffset]
		b.congestionWindowGain = b.congestionWindowGainConstant
		if b.cycleCurrentOffset == 0 {
			b.bwBeforeProbeUp = b.bandwidthEstimate()
			b.fastClimbRounds = 0
		} else if b.cycleCurrentOffset >= 4 {
			b.bwBeforeProbeUp = 0
		}
	}
}

// Tracks for how many round-trips the bandwidth has not increased
// significantly.
func (b *bbrSender) checkIfFullBandwidthReached(lastPacketSendState *sendTimeState) {
	if b.lastSampleIsAppLimited || b.crState == crUnvalidated || b.crState == crValidating {
		return
	}

	target := Bandwidth(float64(b.bandwidthAtLastRound) * startupGrowthTarget)
	if b.bandwidthEstimate() >= target {
		b.bandwidthAtLastRound = b.bandwidthEstimate()
		b.roundsWithoutBandwidthGain = 0
		if b.expireAckAggregationInStartup {
			// Expire old excess delivery measurements now that bandwidth increased.
			b.sampler.ResetMaxAckHeightTracker(0, b.roundTripCount)
		}
		return
	}

	b.roundsWithoutBandwidthGain++
	if b.roundsWithoutBandwidthGain >= b.numStartupRtts ||
		b.shouldExitStartupDueToLoss(lastPacketSendState) {
		b.isAtFullBandwidth = true
	}
}

// Transitions from STARTUP to DRAIN and from DRAIN to PROBE_BW if
// appropriate.
func (b *bbrSender) maybeExitStartupOrDrain(now monotime.Time) {
	if b.mode == bbrModeStartup && b.isAtFullBandwidth {
		b.mode = bbrModeDrain
		// b.maybeTraceStateChange(logging.CongestionStateDrain)
		b.pacingGain = b.drainGain
		b.congestionWindowGain = b.highCwndGain
	}
	if b.mode == bbrModeDrain && b.bytesInFlight <= b.getTargetCongestionWindow(1) {
		b.enterProbeBandwidthMode(now)
	}
}

// Decides whether to enter or exit PROBE_RTT.
func (b *bbrSender) maybeEnterOrExitProbeRtt(now monotime.Time, isRoundStart, minRttExpired bool) {
	if minRttExpired && !b.exitingQuiescence && b.mode != bbrModeProbeRtt {
		b.mode = bbrModeProbeRtt
		// b.maybeTraceStateChange(logging.CongestionStateProbRtt)
		b.pacingGain = 1.0
		// Do not decide on the time to exit PROBE_RTT until the |bytes_in_flight|
		// is at the target small value.
		b.exitProbeRttAt = monotime.Time(0)
	}

	if b.mode == bbrModeProbeRtt {
		b.sampler.OnAppLimited()
		// b.maybeTraceStateChange(logging.CongestionStateApplicationLimited)

		if b.exitProbeRttAt.IsZero() {
			// If the window has reached the appropriate size, schedule exiting
			// PROBE_RTT.  The CWND during PROBE_RTT is kMinimumCongestionWindow, but
			// we allow an extra packet since QUIC checks CWND before sending a
			// packet.
			if b.bytesInFlight < b.probeRttCongestionWindow()+congestion.MaxPacketBufferSize {
				b.exitProbeRttAt = now.Add(probeRttTime)
				b.probeRttRoundPassed = false
			}
		} else {
			if isRoundStart {
				b.probeRttRoundPassed = true
			}
			if now.Sub(b.exitProbeRttAt) >= 0 && b.probeRttRoundPassed {
				b.minRttTimestamp = now
				if !b.isAtFullBandwidth {
					b.enterStartupMode(now)
				} else {
					b.enterProbeBandwidthMode(now)
				}
			}
		}
	}

	b.exitingQuiescence = false
}

// Determines whether BBR needs to enter, exit or advance state of the
// recovery.
func (b *bbrSender) updateRecoveryState(lastAckedPacket congestion.PacketNumber, hasLosses bool, eventBytesLost congestion.ByteCount, isRoundStart bool) {
	// Disable recovery in startup, if loss-based exit is enabled.
	if !b.isAtFullBandwidth {
		return
	}

	// On ProfileWhyNet, apply Google BBRv2/v3's 2% loss floor (or 1.5x verified non-congestion
	// random channel loss) to BOTH entering AND extending/exiting recovery. Without this on
	// exit, a single 0.1%-1% random 5G drop out of 4,000 packets/RTT endlessly extends
	// endRecoveryAt and traps the connection in Recovery forever!
	significantLoss := hasLosses
	if significantLoss && b.profile.name == "whynet" {
		allowFrac := 0.02
		if !b.lossCongested && b.drainFateRuns > 0 && b.lossDrain*1.5 > allowFrac {
			allowFrac = b.lossDrain * 1.5
			if allowFrac > 0.25 {
				allowFrac = 0.25
			}
		}
		allowLost := 4 * b.maxDatagramSize
		if fracAllow := congestion.ByteCount(float64(b.bytesInFlight+b.bytesAckedInRound) * allowFrac); fracAllow > allowLost {
			allowLost = fracAllow
		}
		if b.bytesLostInRound+eventBytesLost <= allowLost {
			significantLoss = false
		}
	}

	// Exit recovery when there are no significant losses for a round.
	if significantLoss {
		b.endRecoveryAt = b.lastSentPacket
	}

	switch b.recoveryState {
	case bbrRecoveryStateNotInRecovery:
		if significantLoss {
			b.recoveryState = bbrRecoveryStateConservation
			// This will cause the |recovery_window_| to be set to the correct
			// value in CalculateRecoveryWindow().
			b.recoveryWindow = 0
			// Since the conservation phase is meant to be lasting for a whole
			// round, extend the current round as if it were started right now.
			b.currentRoundTripEnd = b.lastSentPacket
		}
	case bbrRecoveryStateConservation:
		if isRoundStart {
			b.recoveryState = bbrRecoveryStateGrowth
		}
		fallthrough
	case bbrRecoveryStateGrowth:
		// Exit recovery if appropriate.
		if !significantLoss && lastAckedPacket > b.endRecoveryAt {
			b.recoveryState = bbrRecoveryStateNotInRecovery
		}
	}
}

// Determines the appropriate pacing rate for the connection.
func (b *bbrSender) calculatePacingRate(bytesLost congestion.ByteCount) {
	if b.bandwidthEstimate() == 0 {
		return
	}

	targetRate := Bandwidth(b.pacingGain * float64(b.bandwidthEstimate()))
	if b.isAtFullBandwidth {
		if b.mode == bbrModeProbeBw && b.pacingGain == 1.0 {
			if b.profile.cruiseMargin > 0 {
				targetRate = Bandwidth(b.profile.cruiseMargin * float64(targetRate))
			}
			// Compensate verified non-congestion random loss ONLY during flat 1.0x Cruise
			// (never inflating 1.15x ProbeUP or 0.90x Drain).
			if comp := b.lossCompensationFactor(); comp > 1.0 {
				targetRate = Bandwidth(comp * float64(targetRate))
			}
		}
		b.pacingRate = targetRate
		return
	}
	if b.crState == crUnvalidated || b.crState == crValidating {
		b.pacingRate = targetRate
		return
	}

	// Pace at the rate of initial_window / RTT as soon as RTT measurements are
	// available.
	if b.pacingRate == 0 && b.rttStats != nil && b.rttStats.MinRTT() != 0 {
		b.pacingRate = BandwidthFromDelta(b.initialCongestionWindow, b.rttStats.MinRTT())
		return
	}

	if b.detectOvershooting {
		b.bytesLostWhileDetectingOvershooting += bytesLost
		// Check for overshooting with network parameters adjusted when pacing rate
		// > target_rate and loss has been detected.
		if b.pacingRate > targetRate && b.bytesLostWhileDetectingOvershooting > 0 {
			if b.hasNoAppLimitedSample ||
				b.bytesLostWhileDetectingOvershooting*congestion.ByteCount(b.bytesLostMultiplierWhileDetectingOvershooting) > b.initialCongestionWindow {
				// We are fairly sure overshoot happens if 1) there is at least one
				// non app-limited bw sample or 2) half of IW gets lost. Slow pacing
				// rate.
				b.pacingRate = Max(targetRate, BandwidthFromDelta(b.cwndToCalculateMinPacingRate, b.getMinRtt()))
				b.bytesLostWhileDetectingOvershooting = 0
				b.detectOvershooting = false
			}
		}
	}

	// Do not decrease the pacing rate during startup.
	b.pacingRate = Max(b.pacingRate, targetRate)
}

// Determines the appropriate congestion window for the connection.
func (b *bbrSender) calculateCongestionWindow(bytesAcked, excessAcked congestion.ByteCount) {
	if b.mode == bbrModeProbeRtt {
		return
	}

	targetWindow := b.getTargetCongestionWindow(b.congestionWindowGain)
	if b.isAtFullBandwidth {
		if comp := b.lossCompensationFactor(); comp > 1.0 {
			targetWindow = congestion.ByteCount(comp * float64(targetWindow))
		}
		// Add the max recently measured ack aggregation to CWND (optionally capped to prevent shallow-queue overflow).
		ackH := b.sampler.MaxAckHeight()
		if b.profile.maxAckHeightBdpCap > 0 {
			if capBytes := b.getTargetCongestionWindow(b.profile.maxAckHeightBdpCap); ackH > capBytes {
				ackH = capBytes
			}
		}
		targetWindow += ackH
	} else if b.enableAckAggregationDuringStartup {
		// Add the most recent excess acked.  Because CWND never decreases in
		// STARTUP, this will automatically create a very localized max filter.
		targetWindow += excessAcked
	}

	// Instead of immediately setting the target CWND as the new one, BBR grows
	// the CWND towards |target_window| by only increasing it |bytes_acked| at a
	// time.
	if b.isAtFullBandwidth {
		b.congestionWindow = Min(targetWindow, b.congestionWindow+bytesAcked)
	} else if b.congestionWindow < targetWindow ||
		b.sampler.TotalBytesAcked() < b.initialCongestionWindow {
		// If the connection is not yet out of startup phase, do not decrease the
		// window.
		b.congestionWindow += bytesAcked
	}

	// Enforce the limits on the congestion window.
	b.congestionWindow = Max(b.congestionWindow, b.minCongestionWindow)
	b.congestionWindow = Min(b.congestionWindow, b.maxCongestionWindow)
}

// Determines the appropriate window that constrains the in-flight during recovery.
func (b *bbrSender) calculateRecoveryWindow(bytesAcked, bytesLost congestion.ByteCount) {
	if b.recoveryState == bbrRecoveryStateNotInRecovery {
		return
	}

	// Set up the initial recovery window.
	if b.recoveryWindow == 0 {
		b.recoveryWindow = b.bytesInFlight + bytesAcked
		b.recoveryWindow = Max(b.minCongestionWindow, b.recoveryWindow)
		return
	}

	// Remove losses from the recovery window, while accounting for a potential
	// integer underflow.
	if b.recoveryWindow >= bytesLost {
		b.recoveryWindow = b.recoveryWindow - bytesLost
	} else {
		b.recoveryWindow = b.maxDatagramSize
	}

	// In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
	// release additional |bytes_acked| to achieve a slow-start-like behavior.
	if b.recoveryState == bbrRecoveryStateGrowth {
		b.recoveryWindow += bytesAcked
	}

	// Always allow sending at least |bytes_acked| in response.
	b.recoveryWindow = Max(b.recoveryWindow, b.bytesInFlight+bytesAcked)
	b.recoveryWindow = Max(b.minCongestionWindow, b.recoveryWindow)
}

// Return whether we should exit STARTUP due to excessive loss.
func (b *bbrSender) shouldExitStartupDueToLoss(lastPacketSendState *sendTimeState) bool {
	if b.numLossEventsInRound < defaultStartupFullLossCount || !lastPacketSendState.isValid {
		return false
	}

	inflightAtSend := lastPacketSendState.bytesInFlight
	lossThresh := quicBbr2DefaultLossThreshold
	if b.profile.name == "whynet" {
		lossThresh = 0.06
		if rl := b.lossDrain * 2.0; rl > lossThresh {
			lossThresh = rl
		}
		if hl := b.crHint.RandomLoss * 2.0; hl > lossThresh {
			lossThresh = hl
		}
	}

	if inflightAtSend > 0 && b.bytesLostInRound > 0 {
		if b.bytesLostInRound > congestion.ByteCount(float64(inflightAtSend)*lossThresh) {
			return true
		}
		return false
	}
	return false
}

func bdpFromRttAndBandwidth(rtt time.Duration, bandwidth Bandwidth) congestion.ByteCount {
	return congestion.ByteCount(rtt) * congestion.ByteCount(bandwidth) / congestion.ByteCount(BytesPerSecond) / congestion.ByteCount(time.Second)
}

func (b *bbrSender) OnPacketNeutered(packetNumber congestion.PacketNumber) {
	b.sampler.OnPacketNeutered(packetNumber)
}

// OnPacketsLost is called to notify the congestion controller about the lowest unacked packet number.
// This allows cleanup of obsolete packet state data.
func (b *bbrSender) OnPacketsLost(leastUnacked congestion.PacketNumber) {
	b.sampler.RemoveObsoletePackets(leastUnacked)
}

// OnAppLimited is called when the application has no data to send but cwnd is not fully utilized.
func (b *bbrSender) OnAppLimited(bytesInFlight congestion.ByteCount) {
	if bytesInFlight >= b.GetCongestionWindow() {
		return
	}
	b.sampler.OnAppLimited()
}

// --- WhyBBRv3.5 Clean-Room Congestion Intelligence ---

// updateLossFate separates rate-independent channel loss (observed during DRAIN,
// app-limited intervals, or ProbeBW < 1.0x drain phases) from rate-dependent queue
// overflow (observed during ProbeBW 1.0x cruise).
func (b *bbrSender) updateLossFate(sample congestionEventSample) {
	const minFateBucket = congestion.ByteCount(64 << 10)

	b.fateDrainAcked += sample.phaseAcked[sendPhaseDrain]
	b.fateDrainLost += sample.phaseLost[sendPhaseDrain]
	if total := b.fateDrainAcked + b.fateDrainLost; total >= minFateBucket {
		ld := float64(b.fateDrainLost) / float64(total)
		if b.drainFateRuns == 0 {
			b.lossDrain = ld
		} else {
			b.lossDrain += 0.25 * (ld - b.lossDrain)
		}
		b.drainFateRuns++
		b.fateDrainAcked = 0
		b.fateDrainLost = 0
	}

	b.fateCruiseAcked += sample.phaseAcked[sendPhaseCruise]
	b.fateCruiseLost += sample.phaseLost[sendPhaseCruise]
	if total := b.fateCruiseAcked + b.fateCruiseLost; total >= minFateBucket {
		lu := float64(b.fateCruiseLost) / float64(total)
		if b.cruiseFateRuns == 0 {
			b.lossCruise = lu
		} else {
			b.lossCruise += 0.25 * (lu - b.lossCruise)
		}
		b.cruiseFateRuns++
		b.fateCruiseAcked = 0
		b.fateCruiseLost = 0
	}

	margin := b.lossDrain * 0.25
	if margin < 0.015 {
		margin = 0.015
	}
	b.lossCongested = b.cruiseFateRuns > 0 && b.drainFateRuns > 0 && b.lossCruise > b.lossDrain+margin
	if b.lossCallback != nil && b.drainFateRuns > 0 {
		b.lossCallback(b.ObservedRandomLoss())
	}
}

// lossCompensationFactor returns 1/(1-p) when verified random non-congestion loss >= 2%,
// capped at p <= 0.25 (max 1.333x), and returns 1.0 on clean or congested links.
func (b *bbrSender) lossCompensationFactor() float64 {
	if b.profile.name != "whynet" || b.drainFateRuns < 1 || b.lossCongested || b.lossDrain < 0.02 {
		return 1.0
	}
	p := b.lossDrain
	if p > 0.25 {
		p = 0.25
	}
	return 1.0 / (1.0 - p)
}

// checkStartupHyStartAndPolicer implements a zero-queue hard policer overrun exit guard.
// Note: RFC 9406 HyStart++ RTT-threshold exit is intentionally NOT used inside BBR Startup
// because BBR intentionally paces at 2.77x with 1.85x CWND cap and 5G cellular jitter/ACK
// aggregation routinely lifts RTT >1.35x minRTT while bandwidth is still rapidly climbing.
func (b *bbrSender) checkStartupHyStartAndPolicer(eventTime monotime.Time) {
	if b.mode != bbrModeStartup || b.isAtFullBandwidth || b.crState == crUnvalidated || b.crState == crValidating {
		return
	}

	// Hard Token-Bucket Policer Overrun Guard:
	// If two consecutive >=32-packet Startup rounds lose >50% while delivery plateaus,
	// we hit a zero-queue rate policer whose initial burst inflated maxBandwidth.
	var roundRate Bandwidth
	if b.roundStartTime != 0 && eventTime.After(b.roundStartTime) && b.bytesAckedInRound > 0 {
		roundRate = BandwidthFromDelta(b.bytesAckedInRound, eventTime.Sub(b.roundStartTime))
	}
	if b.bytesAckedInRound+b.bytesLostInRound >= 32*b.maxDatagramSize && b.bytesLostInRound > b.bytesAckedInRound {
		b.policerLossRounds++
		if b.policerLossRounds >= 2 && roundRate > 0 && b.prevRoundDeliveredRate > 0 {
			hi := Max(roundRate, b.prevRoundDeliveredRate)
			lo := Min(roundRate, b.prevRoundDeliveredRate)
			if float64(lo) >= 0.60*float64(hi) {
				if hi < b.bandwidthEstimate() {
					b.maxBandwidth.Reset(hi, b.roundTripCount)
				}
				b.isAtFullBandwidth = true
			}
		}
	} else {
		b.policerLossRounds = 0
	}
	if roundRate > 0 {
		b.prevRoundDeliveredRate = roundRate
	}
}

// advanceCarefulResume drives the RFC 9959 Careful Resume state machine.
func (b *bbrSender) advanceCarefulResume(eventTime monotime.Time, sample congestionEventSample) {
	switch b.crState {
	case crRecon:
		if b.mode != bbrModeStartup || b.isAtFullBandwidth || b.minRtt == 0 {
			return
		}
		if b.sampler.IsAppLimited() || b.bytesInFlight < b.initialCongestionWindow/2 {
			return
		}
		if b.minRtt < b.crHint.MinRtt/2 || b.minRtt > b.crHint.MinRtt*2 {
			b.crState = crDone
			return
		}
		jumpBw := Bandwidth(float64(b.crHint.Bandwidth) * 0.5)
		if jumpBw <= b.bandwidthEstimate() {
			b.crState = crDone
			return
		}
		// RFC 9959 §4.2: jump BOTH pacing rate and CWND to half the remembered BDP
		// so the unvalidated flight actually probes at 0.5x remembered rate immediately!
		b.maxBandwidth.Update(jumpBw, b.roundTripCount)
		jumpCwnd := bdpFromRttAndBandwidth(b.minRtt, jumpBw)
		jumpCwnd = Max(jumpCwnd, b.initialCongestionWindow)
		jumpCwnd = Min(jumpCwnd, b.maxCongestionWindow)
		if jumpCwnd > b.congestionWindow {
			b.congestionWindow = jumpCwnd
		}
		if b.crHint.RandomLoss >= 0.02 && b.drainFateRuns == 0 {
			rl := b.crHint.RandomLoss
			if rl > 0.25 {
				rl = 0.25
			}
			b.lossDrain = rl
			b.drainFateRuns = 1
			if b.lossCallback != nil {
				b.lossCallback(b.ObservedRandomLoss())
			}
		}
		b.pacingGain = 1.0
		b.congestionWindowGain = 1.25
		b.crJumpStart = eventTime
		b.crJumpEnd = eventTime.Add(b.minRtt)
		b.crSentBytes = 0
		b.crAckedBytes = 0
		b.crLostBytes = 0
		b.crMinRtt = 0
		b.crState = crUnvalidated

	case crUnvalidated:
		b.crAckedBytes += sample.phaseAcked[sendPhaseCR]
		b.crLostBytes += sample.phaseLost[sendPhaseCR]
		if sample.sampleRtt != infRTT && (b.crMinRtt == 0 || sample.sampleRtt < b.crMinRtt) {
			b.crMinRtt = sample.sampleRtt
		}
		if !eventTime.Before(b.crJumpEnd) {
			b.crState = crValidating
		}

	case crValidating:
		b.crAckedBytes += sample.phaseAcked[sendPhaseCR]
		b.crLostBytes += sample.phaseLost[sendPhaseCR]
		if sample.sampleRtt != infRTT && (b.crMinRtt == 0 || sample.sampleRtt < b.crMinRtt) {
			b.crMinRtt = sample.sampleRtt
		}
		resolved := b.crAckedBytes + b.crLostBytes
		timedOut := b.minRtt > 0 && eventTime.After(b.crJumpEnd.Add(2*b.minRtt))
		if resolved < b.crSentBytes && !timedOut {
			return
		}
		lossRate := 0.0
		if resolved > 0 {
			lossRate = float64(b.crLostBytes) / float64(resolved)
		}
		usual := b.crHint.RandomLoss
		if usual < 0.02 {
			usual = 0.02
		}
		excessMargin := usual * 0.5
		if excessMargin < 0.06 {
			excessMargin = 0.06
		}
		excessLoss := lossRate > usual+excessMargin
		// Use round-minimum RTT (not single-packet max jitter) with generous 5G headroom so
		// cellular ACK aggregation bursts never trigger false Safe Retreat, while a genuine
		// capacity collapse (e.g. 320M -> 60M standing queue) still retreats cleanly.
		standingQueue := b.minRtt > 0 && b.crMinRtt > time.Duration(float64(b.minRtt)*1.75)+35*time.Millisecond
		if excessLoss || standingQueue {
			// Measure delivered rate over the actual 1-RTT jump send window (crJumpEnd - crJumpStart),
			// NOT the 2.5-RTT validation tail, to avoid dividing 1 RTT of bytes by 2.5 RTTs!
			sendDur := b.crJumpEnd.Sub(b.crJumpStart)
			if sendDur < b.minRtt {
				sendDur = b.minRtt
			}
			retreatBw := Bandwidth(0.75 * float64(BandwidthFromDelta(b.crAckedBytes, sendDur)))
			if retreatBw > 0 {
				b.maxBandwidth.Reset(retreatBw, b.roundTripCount)
				retreatCwnd := Max(b.minCongestionWindow, bdpFromRttAndBandwidth(b.minRtt, retreatBw))
				if retreatCwnd < b.congestionWindow {
					b.congestionWindow = retreatCwnd
				}
			} else {
				b.maxBandwidth.Clear()
				b.congestionWindow = b.initialCongestionWindow
			}
		}
		// Never impose an artificial crCeiling below real capacity: always let normal Startup
		// discover full current bandwidth and exit cleanly via 3-RTT plateau detection!
		b.roundsWithoutBandwidthGain = 0
		b.bandwidthAtLastRound = 0
		b.policerLossRounds = 0
		b.enterStartupMode(eventTime)
		b.crState = crDone
	}
}
