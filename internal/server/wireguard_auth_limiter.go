package server

import (
	"sync"
	"time"
)

const (
	wireGuardAuthMaxFailures = 5
	wireGuardAuthWindow      = 10 * time.Minute
	wireGuardAuthBlock       = 5 * time.Minute
)

type wireGuardAuthFailure struct {
	count       int
	firstFailed time.Time
	blockedTo   time.Time
}

// wireGuardAuthLimiter is a small in-memory per-source limiter for the
// high-entropy one-time enrollment and device credentials. The registry still
// performs constant-time credential comparisons and records bounded audit data.
type wireGuardAuthLimiter struct {
	mu       sync.Mutex
	failures map[string]wireGuardAuthFailure
}

func (l *wireGuardAuthLimiter) allow(ip string) (bool, time.Duration) {
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.failures == nil {
		l.failures = make(map[string]wireGuardAuthFailure)
	}
	for key, state := range l.failures {
		blockExpired := !state.blockedTo.IsZero() && !now.Before(state.blockedTo) && state.count == 0
		windowExpired := !state.firstFailed.IsZero() && now.Sub(state.firstFailed) > wireGuardAuthWindow
		if blockExpired || windowExpired {
			delete(l.failures, key)
		}
	}
	state, ok := l.failures[ip]
	if !ok {
		if len(l.failures) >= 4096 {
			return false, wireGuardAuthBlock
		}
		return true, 0
	}
	if now.Before(state.blockedTo) {
		return false, time.Until(state.blockedTo)
	}
	if !state.firstFailed.IsZero() && now.Sub(state.firstFailed) > wireGuardAuthWindow {
		delete(l.failures, ip)
		return true, 0
	}
	return true, 0
}

func (l *wireGuardAuthLimiter) fail(ip string) {
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		l.failures = make(map[string]wireGuardAuthFailure)
	}
	now := time.Now()
	state := l.failures[ip]
	if state.firstFailed.IsZero() || now.Sub(state.firstFailed) > wireGuardAuthWindow {
		state = wireGuardAuthFailure{firstFailed: now}
	}
	state.count++
	if state.count >= wireGuardAuthMaxFailures {
		state.count = 0
		state.firstFailed = time.Time{}
		state.blockedTo = now.Add(wireGuardAuthBlock)
	}
	l.failures[ip] = state
	if len(l.failures) > 4096 {
		for key, entry := range l.failures {
			if !entry.blockedTo.IsZero() && !now.Before(entry.blockedTo) {
				delete(l.failures, key)
			}
		}
	}
}

func (l *wireGuardAuthLimiter) success(ip string) {
	l.mu.Lock()
	delete(l.failures, ip)
	l.mu.Unlock()
}
