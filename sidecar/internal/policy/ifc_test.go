package policy

import (
	"testing"
	"time"
)

func TestIFCLatticePreventsTraceparentResetBypass(t *testing.T) {
	// In enforce mode, rotating traceparent must NOT create a clean session key for the same principal.
	k1 := BuildIFCSessionKey("agent-1", "user:alice", "", "00-aaaa-01", true)
	k2 := BuildIFCSessionKey("agent-1", "user:alice", "", "00-bbbb-01", true)
	if k1 != k2 {
		t.Fatalf("expected enforce-mode session key to ignore client traceparent rotation, got %q != %q", k1, k2)
	}
}

func TestIFCLatticeBlocksLethalTrifectaAndSupportsShadowMode(t *testing.T) {
	tracker := NewIFCTracker(15*time.Minute, 100)
	now := time.Now()
	sessKey := BuildIFCSessionKey("billing-agent", "user:alice", "mcp-sess-1", "00-1111-01", true)

	// 1. Clean session can call sensitive/external tools.
	cleanSink := IFCSinkConstraint{RequireTrusted: true, MaxOutputConfidentiality: "public"}
	if v := CheckIFCSink(tracker.Get(sessKey, now), cleanSink, false); v != nil {
		t.Fatalf("expected clean session to pass, got %+v", v)
	}

	// 2. Agent reads an untrusted external GitHub issue.
	lbl := tracker.Join(sessKey, SessionLabel{Integrity: IntegrityUntrusted}, now)
	if lbl.Integrity != IntegrityUntrusted {
		t.Fatalf("expected untrusted integrity, got %s", lbl.Integrity)
	}

	// 3. Subsequent privileged write is blocked in enforce mode...
	if v := CheckIFCSink(lbl, IFCSinkConstraint{RequireTrusted: true}, false); v == nil || v.Code != "IFC_INTEGRITY_VIOLATION" || v.Action != "block" {
		t.Fatalf("expected IFC_INTEGRITY_VIOLATION block, got %+v", v)
	}
	// ...and recorded as shadow_deny in shadow mode.
	if v := CheckIFCSink(lbl, IFCSinkConstraint{RequireTrusted: true}, true); v == nil || v.Action != "shadow_deny" {
		t.Fatalf("expected shadow_deny in shadow mode, got %+v", v)
	}

	// 4. Scrubber hit auto-promotes confidentiality to SECRET, blocking public egress while keeping UNTRUSTED.
	lbl = tracker.PromoteSecret(sessKey, now)
	if lbl.Integrity != IntegrityUntrusted || lbl.Confidentiality != ConfidentialitySecret {
		t.Fatalf("expected (untrusted, secret), got (%s, %s)", lbl.Integrity, lbl.Confidentiality)
	}
	if v := CheckIFCSink(lbl, IFCSinkConstraint{MaxOutputConfidentiality: "internal"}, false); v == nil || v.Code != "IFC_CONFIDENTIALITY_VIOLATION" {
		t.Fatalf("expected IFC_CONFIDENTIALITY_VIOLATION, got %+v", v)
	}
}
