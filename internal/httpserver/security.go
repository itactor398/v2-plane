package httpserver

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var passwordLoginRateLimiter = newPasswordLoginLimiter(5, 10*time.Minute, 15*time.Minute)

type passwordLoginLimiter struct {
	mu            sync.Mutex
	maxFailures   int
	window        time.Duration
	blockDuration time.Duration
	items         map[string]passwordLoginEntry
}

type passwordLoginEntry struct {
	Failures     []time.Time
	BlockedUntil time.Time
}

func newPasswordLoginLimiter(maxFailures int, window, blockDuration time.Duration) *passwordLoginLimiter {
	return &passwordLoginLimiter{
		maxFailures:   maxFailures,
		window:        window,
		blockDuration: blockDuration,
		items:         map[string]passwordLoginEntry{},
	}
}

func (l *passwordLoginLimiter) blocked(clientIP, username string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.items[l.key(clientIP, username)]
	if entry.BlockedUntil.After(now) {
		return true
	}
	if !entry.BlockedUntil.IsZero() && !entry.BlockedUntil.After(now) {
		entry.BlockedUntil = time.Time{}
		entry.Failures = nil
		l.items[l.key(clientIP, username)] = entry
	}
	return false
}

func (l *passwordLoginLimiter) registerFailure(clientIP, username string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := l.key(clientIP, username)
	entry := l.items[key]
	entry.Failures = pruneFailureWindow(entry.Failures, now, l.window)
	entry.Failures = append(entry.Failures, now)
	if len(entry.Failures) >= l.maxFailures {
		entry.BlockedUntil = now.Add(l.blockDuration)
		entry.Failures = nil
	}
	l.items[key] = entry
}

func (l *passwordLoginLimiter) reset(clientIP, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.items, l.key(clientIP, username))
}

func (l *passwordLoginLimiter) key(clientIP, username string) string {
	return strings.ToLower(strings.TrimSpace(clientIP)) + "|" + strings.ToLower(strings.TrimSpace(username))
}

func pruneFailureWindow(items []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(items) == 0 {
		return nil
	}
	out := items[:0]
	for _, item := range items {
		if now.Sub(item) <= window {
			out = append(out, item)
		}
	}
	return out
}

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])
	if forwarded != "" {
		return forwarded
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
