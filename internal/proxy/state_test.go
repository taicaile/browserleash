package proxy

import (
	"encoding/json"
	"fmt"
	"testing"
)

// PR #2 Round 2 P2 #5: Verify sessionTrackState enforces strict <= 1024 bounds across
// 4,096 distinct root frames, 10,000 attach/detach cycles of a reused child frame ID,
// and >1,024 distinct subframes and allowed execution contexts.
func TestSessionTrackStateStrictBounds(t *testing.T) {
	st := newSessionTrackState()

	// 1. 4,096 distinct root frames must NOT grow any child frame tracking map.
	for i := 0; i < 4096; i++ {
		st.setMainFrame(fmt.Sprintf("ROOT-%d", i), "https://example.com:443")
		if st.frameQueue.Len() != 0 || len(st.subframeIDs) != 0 || len(st.frameVisibility) != 0 || len(st.frameOrigin) != 0 {
			t.Fatalf("root frame %d polluted child maps: queue=%d sub=%d vis=%d orig=%d",
				i, st.frameQueue.Len(), len(st.subframeIDs), len(st.frameVisibility), len(st.frameOrigin))
		}
	}
	if st.mainFrameID != "ROOT-4095" {
		t.Fatalf("mainFrameID = %q, want ROOT-4095", st.mainFrameID)
	}

	// 2. 10,000 attach/detach cycles of a reused frame ID must keep at most 1 queue entry
	//    while attached and 0 after detach (never accumulating stale queue entries).
	for i := 0; i < 10000; i++ {
		st.trackSubframe("F-reused", "ROOT-4095", frameUnknown)
		st.pendingAttach["F-reused"] = json.RawMessage(`{"frameId":"F-reused","parentFrameId":"ROOT-4095"}`)
		if st.frameQueue.Len() != 1 || len(st.frameElem) != 1 || len(st.subframeIDs) != 1 {
			t.Fatalf("cycle %d after attach: queue=%d elem=%d sub=%d, want all 1",
				i, st.frameQueue.Len(), len(st.frameElem), len(st.subframeIDs))
		}
		st.detachFrame("F-reused")
		if st.frameQueue.Len() != 0 || len(st.frameElem) != 0 || len(st.subframeIDs) != 0 || len(st.pendingAttach) != 0 {
			t.Fatalf("cycle %d after detach: queue=%d elem=%d sub=%d pending=%d, want all 0",
				i, st.frameQueue.Len(), len(st.frameElem), len(st.subframeIDs), len(st.pendingAttach))
		}
	}

	// 3. 2,500 distinct subframes and 2,500 allowed contexts stay strictly <= 1,024 at every step.
	for i := 1; i <= 2500; i++ {
		fid := fmt.Sprintf("F-%d", i)
		st.trackSubframe(fid, "ROOT-4095", frameAllowed)
		st.frameOrigin[fid] = "https://example.com:443"
		st.frameURL[fid] = "https://example.com/frame"
		st.publishedFrames[fid] = true
		st.pendingAttach[fid] = json.RawMessage(`{}`)
		st.allowContext(int64(i), fmt.Sprintf("UID-%d", i), fid, "https://example.com")
		reqID := fmt.Sprintf("REQ-%d", i)
		st.setRequestAllowed(reqID, fmt.Sprintf("https://example.com/hop/%d", i))
		st.requestMeta[reqID] = requestOriginMeta{frameID: fid, documentURL: "https://example.com/"}

		if len(st.requests) > maxTrackedRequestsPerSession ||
			len(st.requestURLs) > maxTrackedRequestsPerSession ||
			len(st.requestHops) > maxTrackedRequestsPerSession ||
			len(st.requestMeta) > maxTrackedRequestsPerSession ||
			len(st.requestOrder) > maxTrackedRequestsPerSession {
			t.Fatalf("step %d exceeded request bound %d: reqs=%d urls=%d hops=%d meta=%d order=%d",
				i, maxTrackedRequestsPerSession, len(st.requests), len(st.requestURLs), len(st.requestHops), len(st.requestMeta), len(st.requestOrder))
		}

		if st.frameQueue.Len() > maxTrackedFramesPerSession ||
			len(st.frameElem) > maxTrackedFramesPerSession ||
			len(st.subframeIDs) > maxTrackedFramesPerSession ||
			len(st.frameParent) > maxTrackedFramesPerSession ||
			len(st.frameVisibility) > maxTrackedFramesPerSession ||
			len(st.frameOrigin) > maxTrackedFramesPerSession ||
			len(st.frameURL) > maxTrackedFramesPerSession ||
			len(st.publishedFrames) > maxTrackedFramesPerSession ||
			len(st.pendingAttach) > maxTrackedFramesPerSession {
			t.Fatalf("step %d exceeded frame bound %d: queue=%d sub=%d parent=%d vis=%d orig=%d url=%d pub=%d pend=%d",
				i, maxTrackedFramesPerSession,
				st.frameQueue.Len(), len(st.subframeIDs), len(st.frameParent),
				len(st.frameVisibility), len(st.frameOrigin), len(st.frameURL), len(st.publishedFrames), len(st.pendingAttach))
		}
		if st.contextQueue.Len() > maxTrackedContextsPerSession ||
			len(st.contextElem) > maxTrackedContextsPerSession ||
			len(st.allowedContexts) > maxTrackedContextsPerSession ||
			len(st.allowedUniqueContexts) > maxTrackedContextsPerSession ||
			len(st.contextMeta) > maxTrackedContextsPerSession {
			t.Fatalf("step %d exceeded context bound %d: queue=%d elem=%d allowed=%d unique=%d meta=%d",
				i, maxTrackedContextsPerSession, st.contextQueue.Len(), len(st.contextElem), len(st.allowedContexts), len(st.allowedUniqueContexts), len(st.contextMeta))
		}
	}
}
