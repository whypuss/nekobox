package whynet

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Memory-adaptive tuning for macOS, Windows, and OpenWrt routers.
//
// Desktop/laptop hosts (>=1GiB RAM) get full high-BDP cross-border windows
// (7MiB UDP socket buffers, 8MiB/32MiB stream, 16MiB/64MiB conn) while <1GiB
// OpenWrt routers automatically switch to the low-memory profile (2MiB/2MiB/4MiB)
// with strictly byte-bounded reorder buffers so speed tests never OOM.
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

func whynetTotalMemoryBytes() uint64 {
	switch runtime.GOOS {
	case "linux":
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
	case "darwin", "windows", "freebsd", "openbsd", "netbsd":
		return 8 << 30
	}
	return 0
}

func whynetLowMemory() bool {
	whynetLowMemOnce.Do(func() {
		if v := strings.TrimSpace(os.Getenv("WHYNET_LOW_MEM")); v != "" {
			whynetLowMem = v == "1" || strings.EqualFold(v, "true")
			return
		}
		total := whynetTotalMemoryBytes()
		whynetLowMem = total > 0 && total < 1<<30
	})
	return whynetLowMem
}

func whynetSockBufBytes() int {
	def := 7 << 20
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
