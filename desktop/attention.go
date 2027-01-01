package main

import (
	"context"
	"strings"
	"sync"

	"github.com/taicaile/browserleash/desktop/internal/controller"
)

const defaultAttentionHistoryCap = 512

// approvalAttentionTracker deduplicates window bring-to-front attention requests by
// (proxyInstanceID, approval_id) so CDPProxy surfaces AT MOST ONCE per distinct
// approval request within a proxy instance, never steals focus on repeated polls,
// and still alerts cleanly if a reconnected proxy instance reuses apr_1.
type approvalAttentionTracker struct {
	mu         sync.Mutex
	maxHistory int
	lastSeq    uint64
	seen       map[string]struct{}
	order      []string
}

func newApprovalAttentionTracker(maxHistory int) *approvalAttentionTracker {
	if maxHistory <= 0 {
		maxHistory = defaultAttentionHistoryCap
	}
	return &approvalAttentionTracker{
		maxHistory: maxHistory,
		seen:       make(map[string]struct{}),
	}
}

func (t *approvalAttentionTracker) Reset() {
	t.mu.Lock()
	t.lastSeq = 0
	t.seen = make(map[string]struct{})
	t.order = nil
	t.mu.Unlock()
}

// ShouldBringToFront reports true if and only if snap represents a live, unlocked proxy
// carrying at least one pending (instance_id, approval_id) that has not previously triggered attention.
func (t *approvalAttentionTracker) ShouldBringToFront(snap controller.StatusSnapshot) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if snap.SnapshotSeq > 0 {
		if snap.SnapshotSeq < t.lastSeq {
			return false
		}
		t.lastSeq = snap.SnapshotSeq
	}

	if !snap.Running || snap.Locked || len(snap.PendingApprovals) == 0 {
		return false
	}

	instanceKey := strings.TrimSpace(snap.InstanceID)
	triggered := false
	for _, pending := range snap.PendingApprovals {
		id := strings.TrimSpace(pending.ID)
		if id == "" {
			continue
		}
		compositeKey := instanceKey + "\x00" + id
		if _, exists := t.seen[compositeKey]; exists {
			continue
		}
		t.seen[compositeKey] = struct{}{}
		t.order = append(t.order, compositeKey)
		for len(t.order) > t.maxHistory {
			oldest := t.order[0]
			t.order = t.order[1:]
			delete(t.seen, oldest)
		}
		triggered = true
	}
	return triggered
}

func hasWailsFrontend(ctx context.Context) bool {
	return ctx != nil && ctx.Value("frontend") != nil
}
