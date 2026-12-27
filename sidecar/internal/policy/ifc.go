package policy

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// IntegrityLabel represents the trust level of data observed in a session.
// Higher numeric value = less trusted (join-semilattice under bitwise OR / max).
type IntegrityLabel uint8

const (
	IntegrityTrusted   IntegrityLabel = 0
	IntegrityUntrusted IntegrityLabel = 1
)

func (l IntegrityLabel) String() string {
	if l >= IntegrityUntrusted {
		return "untrusted"
	}
	return "trusted"
}

func ParseIntegrityLabel(s string) IntegrityLabel {
	if strings.EqualFold(strings.TrimSpace(s), "untrusted") {
		return IntegrityUntrusted
	}
	return IntegrityTrusted
}

// ConfidentialityLabel represents the sensitivity ceiling of data observed in a session.
// Higher numeric value = more sensitive (join-semilattice under max).
type ConfidentialityLabel uint8

const (
	ConfidentialityPublic   ConfidentialityLabel = 0
	ConfidentialityInternal ConfidentialityLabel = 1
	ConfidentialitySecret   ConfidentialityLabel = 2
)

func (l ConfidentialityLabel) String() string {
	switch l {
	case ConfidentialitySecret:
		return "secret"
	case ConfidentialityInternal:
		return "internal"
	default:
		return "public"
	}
}

func ParseConfidentialityLabel(s string) ConfidentialityLabel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "secret", "pii", "restricted":
		return ConfidentialitySecret
	case "internal", "private":
		return ConfidentialityInternal
	default:
		return ConfidentialityPublic
	}
}

// SessionLabel is a 2D join-semilattice point (Integrity x Confidentiality).
type SessionLabel struct {
	Integrity       IntegrityLabel
	Confidentiality ConfidentialityLabel
}

// Join computes the least upper bound of two labels (monotonically tainting upward).
func (a SessionLabel) Join(b SessionLabel) SessionLabel {
	out := a
	if b.Integrity > out.Integrity {
		out.Integrity = b.Integrity
	}
	if b.Confidentiality > out.Confidentiality {
		out.Confidentiality = b.Confidentiality
	}
	return out
}

// IFCSinkConstraint defines what session taint a tool sink is allowed to accept.
type IFCSinkConstraint struct {
	// RequireTrusted blocks/escalates calls once the session has ingested untrusted content.
	RequireTrusted bool `json:"require_trusted,omitempty"`
	// MaxOutputConfidentiality caps the session sensitivity allowed to flow into this sink
	// ("public" | "internal" | "secret"). Empty means no cap.
	MaxOutputConfidentiality string `json:"max_output_confidentiality,omitempty"`
	// ProducesIntegrity marks what trust level this tool's response introduces.
	ProducesIntegrity string `json:"produces_integrity,omitempty"`
	// ProducesConfidentiality marks what sensitivity level this tool's response introduces.
	ProducesConfidentiality string `json:"produces_confidentiality,omitempty"`
}

// IFCViolation describes a deterministic information-flow violation.
type IFCViolation struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Action  string `json:"action"` // "deny" | "shadow_deny" | "mrtr_escalate"
}

// BuildIFCSessionKey builds an unforgeable session key for IFC taint tracking.
// In enforce mode it NEVER relies solely on client-supplied `traceparent`, preventing
// trivial taint reset by rotating `traceparent` headers across requests.
func BuildIFCSessionKey(agentID, oboPrincipal, mcpSessionID, traceparent string, enforce bool) string {
	agent := strings.TrimSpace(agentID)
	if agent == "" {
		agent = "default"
	}
	obo := strings.TrimSpace(oboPrincipal)
	sess := strings.TrimSpace(mcpSessionID)
	tp := strings.TrimSpace(traceparent)

	if enforce {
		// In enforce mode, bind to verified principal (and optional server-issued MCP session ID).
		// Never allow a client-chosen traceparent alone to partition taint state.
		if obo != "" && sess != "" {
			return fmt.Sprintf("%s::obo:%s::sess:%s", agent, obo, sess)
		}
		if obo != "" {
			return fmt.Sprintf("%s::obo:%s", agent, obo)
		}
		if sess != "" {
			return fmt.Sprintf("%s::sess:%s", agent, sess)
		}
		return fmt.Sprintf("%s::global", agent)
	}

	if obo != "" && sess != "" {
		return fmt.Sprintf("%s::obo:%s::sess:%s", agent, obo, sess)
	}
	if obo != "" {
		return fmt.Sprintf("%s::obo:%s", agent, obo)
	}
	if tp != "" {
		return fmt.Sprintf("%s::tp:%s", agent, tp)
	}
	return fmt.Sprintf("%s::global", agent)
}

type ifcEntry struct {
	label     SessionLabel
	updatedAt time.Time
}

// IFCTracker maintains bounded, TTL-expiring 2D session taint labels in memory.
type IFCTracker struct {
	mu      sync.Mutex
	entries map[string]ifcEntry
	ttl     time.Duration
	maxSize int
}

func NewIFCTracker(ttl time.Duration, maxSize int) *IFCTracker {
	if ttl <= 0 {
		ttl = traceEntryTTL
	}
	if maxSize <= 0 {
		maxSize = maxTrackedTraces
	}
	return &IFCTracker{
		entries: make(map[string]ifcEntry),
		ttl:     ttl,
		maxSize: maxSize,
	}
}

func (t *IFCTracker) Get(key string, now time.Time) SessionLabel {
	if t == nil || key == "" {
		return SessionLabel{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ent, ok := t.entries[key]
	if !ok || now.Sub(ent.updatedAt) > t.ttl {
		return SessionLabel{}
	}
	return ent.label
}

// Join monotonically upgrades the label for `key` and returns the new value.
func (t *IFCTracker) Join(key string, add SessionLabel, now time.Time) SessionLabel {
	if t == nil || key == "" {
		return add
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= t.maxSize {
		for k, v := range t.entries {
			if now.Sub(v.updatedAt) > t.ttl {
				delete(t.entries, k)
			}
		}
		// Strictly cap map size even when active sessions rotate faster than TTL (prevent OOM).
		for len(t.entries) >= t.maxSize {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range t.entries {
				if oldestKey == "" || v.updatedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.updatedAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(t.entries, oldestKey)
		}
	}
	cur := SessionLabel{}
	if ent, ok := t.entries[key]; ok && now.Sub(ent.updatedAt) <= t.ttl {
		cur = ent.label
	}
	next := cur.Join(add)
	t.entries[key] = ifcEntry{label: next, updatedAt: now}
	return next
}

// PromoteSecret automatically elevates session confidentiality to SECRET (e.g. after a scrubber hit).
func (t *IFCTracker) PromoteSecret(key string, now time.Time) SessionLabel {
	return t.Join(key, SessionLabel{Confidentiality: ConfidentialitySecret}, now)
}

// CheckIFCSink evaluates whether a session carrying `current` may invoke a tool with `sink`.
// Defaults to `shadow_deny` when `shadowMode` is true so operators can measure false-positive rates
// with `piton replay` before turning on hard enforcement.
func CheckIFCSink(current SessionLabel, sink IFCSinkConstraint, shadowMode bool) *IFCViolation {
	action := "block"
	if shadowMode {
		action = "shadow_deny"
	}
	if sink.RequireTrusted && current.Integrity >= IntegrityUntrusted {
		return &IFCViolation{
			Code:    "IFC_INTEGRITY_VIOLATION",
			Message: fmt.Sprintf("session integrity is '%s'; tool requires 'trusted' session (possible indirect prompt injection)", current.Integrity),
			Action:  action,
		}
	}
	if strings.TrimSpace(sink.MaxOutputConfidentiality) != "" {
		maxAllowed := ParseConfidentialityLabel(sink.MaxOutputConfidentiality)
		if current.Confidentiality > maxAllowed {
			return &IFCViolation{
				Code:    "IFC_CONFIDENTIALITY_VIOLATION",
				Message: fmt.Sprintf("session confidentiality is '%s'; tool sink allows at most '%s' (possible data exfiltration)", current.Confidentiality, maxAllowed),
				Action:  action,
			}
		}
	}
	return nil
}
