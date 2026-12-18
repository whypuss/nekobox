package whynet

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

// Memory-adaptive tuning.
//
// WhyNet must run on both a 512MB NAT VPS and a flagship phone. The original
// defaults (64MiB QUIC connection windows, 2048-chunk reorder windows, 7MiB
// socket buffers) are desktop-class and can OOM or livelock a small box during
// a speed test.
//
// All limits below are derived once at startup and can be overridden:
//
//	WHYNET_LOW_MEM=1|0        force the low-memory profile
//	WHYNET_SOCKBUF_KB=2048    kernel UDP send/recv buffer per socket
//	WHYNET_QUIC_STREAM_MB=2   initial QUIC stream receive window
//	WHYNET_QUIC_CONN_MB=4     initial QUIC connection receive window
//	WHYNET_REORDER_KB=512     per-stream out-of-order reassembly budget
var (
	whynetLowMemOnce sync.Once
	whynetLowMem     bool
)

func whynetEnvInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// whynetTotalMemoryBytes returns total RAM, or 0 when unknown.
func whynetTotalMemoryBytes() uint64 {
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "MemTotal:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	// Android exposes total RAM through the framework; treat unknown as "normal".
	return 0
}

func whynetLowMemory() bool {
	whynetLowMemOnce.Do(func() {
		if v := strings.TrimSpace(os.Getenv("WHYNET_LOW_MEM")); v != "" {
			whynetLowMem = v == "1" || strings.EqualFold(v, "true")
			return
		}
		total := whynetTotalMemoryBytes()
		whynetLowMem = total > 0 && total < 180<<20
	})
	return whynetLowMem
}

func whynetSockBufBytes() int {
	def := 16 << 20
	if whynetLowMemory() {
		def = 2 << 20
	}
	return whynetEnvInt("WHYNET_SOCKBUF_KB", def>>10) << 10
}

func whynetQUICStreamWindow() int {
	def := 8 << 20
	if whynetLowMemory() {
		def = 2 << 20
	}
	return whynetEnvInt("WHYNET_QUIC_STREAM_MB", def>>20) << 20
}

func whynetQUICConnWindow() int {
	def := 16 << 20
	if whynetLowMemory() {
		def = 4 << 20
	}
	return whynetEnvInt("WHYNET_QUIC_CONN_MB", def>>20) << 20
}

func whynetReorderBudgetBytes() int {
	def := 1 << 20
	if whynetLowMemory() {
		def = 256 << 10
	}
	return whynetEnvInt("WHYNET_REORDER_KB", def>>10) << 10
}

func whynetReorderChunks() int {
	if whynetLowMemory() {
		return 64
	}
	return 256
}
