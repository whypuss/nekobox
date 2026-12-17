package whybbr

import (
	"net"
	"sync"
	"time"
)

const (
	// DefaultPathCacheTTL keeps remembered path parameters fresh across brief reconnects
	// and cellular Wi-Fi <-> 5G handovers without carrying stale hints indefinitely.
	DefaultPathCacheTTL = 10 * time.Minute
	maxPathCacheEntries = 512
)

// ResumeHint stores previously observed steady-state path parameters for RFC 9959 Careful Resume.
type ResumeHint struct {
	Bandwidth  Bandwidth
	MinRtt     time.Duration
	RandomLoss float64 // 0..1 baseline rate-independent loss
	UpdatedAt  time.Time
}

// PathCache is a bounded, thread-safe TTL cache of ResumeHint entries keyed by peer network.
type PathCache struct {
	mu      sync.Mutex
	entries map[string]ResumeHint
	ttl     time.Duration
}

// NewPathCache creates a PathCache with the specified TTL.
func NewPathCache(ttl time.Duration) *PathCache {
	if ttl <= 0 {
		ttl = DefaultPathCacheTTL
	}
	return &PathCache{
		entries: make(map[string]ResumeHint, 64),
		ttl:     ttl,
	}
}

// DefaultPathCache is shared across WhyUDP QUIC connections in the current process.
var DefaultPathCache = NewPathCache(DefaultPathCacheTTL)

// KeyFromAddr converts a remote net.Addr into a roaming-friendly cache key:
// IPv4 addresses are masked to /24 and IPv6 addresses to /48 so cellular CGNAT IP
// rotations within the same carrier subnet still benefit from Careful Resume.
func KeyFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	var ip net.IP
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.TCPAddr:
		ip = a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		ip = net.ParseIP(host)
	}
	if ip == nil {
		return addr.String()
	}
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

// Lookup retrieves a non-expired ResumeHint for key.
func (c *PathCache) Lookup(key string) (ResumeHint, bool) {
	if c == nil || key == "" {
		return ResumeHint{}, false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.entries[key]
	if !ok {
		return ResumeHint{}, false
	}
	if now.Sub(h.UpdatedAt) > c.ttl {
		delete(c.entries, key)
		return ResumeHint{}, false
	}
	return h, true
}

// Store records a fresh ResumeHint for key, evicting expired or oldest entries if full.
func (c *PathCache) Store(key string, hint ResumeHint) {
	if c == nil || key == "" || hint.Bandwidth <= 0 || hint.MinRtt <= 0 {
		return
	}
	now := time.Now()
	hint.UpdatedAt = now
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxPathCacheEntries {
		for k, v := range c.entries {
			if now.Sub(v.UpdatedAt) > c.ttl {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxPathCacheEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range c.entries {
				if oldestKey == "" || v.UpdatedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.UpdatedAt
				}
			}
			if oldestKey != "" {
				delete(c.entries, oldestKey)
			}
		}
	}
	if existing, ok := c.entries[key]; ok && now.Sub(existing.UpdatedAt) <= c.ttl {
		// Smoothly decay rather than letting a single lower-throughput session instantly erase
		// a high-capacity path hint, while still adapting within 2-3 runs if capacity dropped.
		if hint.Bandwidth < existing.Bandwidth {
			hint.Bandwidth = Bandwidth(0.70*float64(existing.Bandwidth) + 0.30*float64(hint.Bandwidth))
		}
	}
	c.entries[key] = hint
}
