// Diode Network Client
// Copyright 2021-2026 Diode
// Licensed under the Diode License, Version 1.1
package rpc

import (
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/diodechain/diode_client/blockquick"
	"github.com/diodechain/diode_client/crypto"
	"github.com/diodechain/diode_client/crypto/secp256k1"
	"github.com/diodechain/diode_client/util"
	bert "github.com/diodechain/gobert"
)

func newTestBlockHeader(t *testing.T, number uint64, parent crypto.Sha3, nonce int64) blockquick.BlockHeader {
	t.Helper()
	priv := make([]byte, 32)
	priv[31] = 1

	txHash := make([]byte, 32)
	stateHash := make([]byte, 32)
	parentCopy := make([]byte, 32)
	copy(parentCopy, parent[:])
	ts := uint64(1700000000) + number
	n := *big.NewInt(nonce)

	// Encode the exact 6-tuple hashed by blockquick.BlockHeader.HashWithoutSig.
	enc, err := bert.Encode([6]bert.Term{parentCopy, stateHash, txHash, ts, number, n})
	if err != nil {
		t.Fatalf("bert.Encode header %d: %v", number, err)
	}
	msgHash := crypto.Sha256(enc)
	sig, err := secp256k1.Sign(msgHash, priv)
	if err != nil {
		t.Fatalf("secp256k1.Sign header %d: %v", number, err)
	}
	pubkey, err := secp256k1.RecoverPubkey(msgHash, sig)
	if err != nil {
		t.Fatalf("secp256k1.RecoverPubkey header %d: %v", number, err)
	}

	bh, err := blockquick.NewHeader(txHash, stateHash, parentCopy, sig, pubkey, ts, number, n)
	if err != nil {
		t.Fatalf("blockquick.NewHeader %d: %v", number, err)
	}
	return bh
}

func buildTestChainHeaders(t *testing.T, start uint64, count int, prev crypto.Sha3, nonceBase int64) []blockquick.BlockHeader {
	t.Helper()
	headers := make([]blockquick.BlockHeader, 0, count)
	for i := 0; i < count; i++ {
		bh := newTestBlockHeader(t, start+uint64(i), prev, nonceBase+int64(i))
		headers = append(headers, bh)
		prev = bh.Hash()
	}
	return headers
}

func setDefaultLastValidForTest(t *testing.T, bn uint64, hash crypto.Sha3) {
	t.Helper()
	orig := defaultLastValidRecord
	defaultLastValidRecord.bn = bn
	defaultLastValidRecord.hash = hash
	t.Cleanup(func() {
		defaultLastValidRecord = orig
	})
}

func newMockChainHook(headers map[uint64]blockquick.BlockHeader, peak uint64, seq []uint64) func(string, ...interface{}) (interface{}, error) {
	return func(method string, args ...interface{}) (interface{}, error) {
		switch method {
		case "getblockpeak":
			return peak, nil
		case "getblockquick2":
			return seq, nil
		case "getblockheader2":
			bn := args[0].(uint64)
			bh, ok := headers[bn]
			if !ok {
				return nil, fmt.Errorf("missing header %d", bn)
			}
			return bh, nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	}
}

func TestValidateAdjacentBlockHeaders(t *testing.T) {
	b38 := newTestBlockHeader(t, 12046238, crypto.Sha3{1}, 1)
	b39Orphan := newTestBlockHeader(t, 12046239, b38.Hash(), 2)
	b39Canon := newTestBlockHeader(t, 12046239, b38.Hash(), 3)
	b40Canon := newTestBlockHeader(t, 12046240, b39Canon.Hash(), 4)
	b41Canon := newTestBlockHeader(t, 12046241, b40Canon.Hash(), 5)
	b40Orphan := newTestBlockHeader(t, 12046240, b39Orphan.Hash(), 6)

	tests := []struct {
		name    string
		anchor  blockquick.BlockHeader
		blocks  []blockquick.BlockHeader
		wantErr string
	}{
		{
			name:   "empty",
			anchor: b38,
			blocks: nil,
		},
		{
			name:   "contiguous canonical chain",
			anchor: b38,
			blocks: []blockquick.BlockHeader{b38, b39Canon, b40Canon, b41Canon},
		},
		{
			name:   "legitimate blockquick jump across gap",
			anchor: b38,
			blocks: []blockquick.BlockHeader{b38, b40Canon, b41Canon},
		},
		{
			name:    "split-brain adjacent orphan and canonical",
			anchor:  b38,
			blocks:  []blockquick.BlockHeader{b38, b39Orphan, b40Canon},
			wantErr: "block header chain mismatch at height 12046239",
		},
		{
			name:    "anchor hash mismatch on first candidate",
			anchor:  b39Canon,
			blocks:  []blockquick.BlockHeader{b39Orphan, b40Orphan},
			wantErr: "block header chain mismatch at height 12046239",
		},
		{
			name:    "anchor parent mismatch when candidate starts at anchor+1",
			anchor:  b39Canon,
			blocks:  []blockquick.BlockHeader{b40Orphan, b41Canon},
			wantErr: "block header chain mismatch at height 12046239",
		},
		{
			name:    "duplicate height with conflicting hashes",
			anchor:  b38,
			blocks:  []blockquick.BlockHeader{b38, b39Orphan, b39Canon},
			wantErr: "block header chain mismatch at height 12046239",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAdjacentBlockHeaders(tc.anchor, tc.blocks)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateNetworkRejectsBoundaryMismatch(t *testing.T) {
	withTempDB(t, func() {
		cm := newRetryTestManager(t)
		const anchorBN uint64 = 12046239
		start := anchorBN - uint64(windowSize) + 1
		baseHeaders := buildTestChainHeaders(t, start, windowSize, crypto.Sha3{9}, 1)
		anchor := baseHeaders[len(baseHeaders)-1]

		// Orphan block at anchorBN+1 points at an orphan anchor hash.
		orphanAnchor := newTestBlockHeader(t, anchorBN, baseHeaders[len(baseHeaders)-2].Hash(), 999)
		b40Orphan := newTestBlockHeader(t, anchorBN+1, orphanAnchor.Hash(), 1000)

		headers := make(map[uint64]blockquick.BlockHeader, windowSize+1)
		for _, bh := range baseHeaders {
			headers[bh.Number()] = bh
		}
		headers[b40Orphan.Number()] = b40Orphan

		setDefaultLastValidForTest(t, anchor.Number(), anchor.Hash())

		c := NewClient("diode://0x01@boundary.example:41046", cm, cm.Config, cm.pool)
		c.callContextHook = newMockChainHook(headers, anchorBN+confirmationSize+5, []uint64{b40Orphan.Number()})
		t.Cleanup(func() { c.srv.Shutdown(0) })

		err := c.validateNetwork()
		if err == nil || !strings.Contains(err.Error(), "block header chain mismatch at height 12046239") {
			t.Fatalf("expected boundary mismatch error, got %v", err)
		}
	})
}

func TestOrderRebuildClientsDeprioritizesTrigger(t *testing.T) {
	c1 := &Client{host: "eu2"}
	c2 := &Client{host: "eu1"}
	c3 := &Client{host: "us1"}

	got := orderRebuildClients([]*Client{c1, c2, c3}, c1)
	want := []*Client{c2, c3, c1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("orderRebuildClients = %v, want %v", got, want)
	}

	// Trigger not in slice leaves order unchanged.
	other := &Client{host: "as1"}
	got = orderRebuildClients([]*Client{c1, c2, c3}, other)
	want = []*Client{c1, c2, c3}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("orderRebuildClients(missing trigger) = %v, want %v", got, want)
	}
}

func TestGlobalBlockquickRebuildRestoresAllClientsAndDeprioritizesTrigger(t *testing.T) {
	withTempDB(t, func() {
		cm := newRetryTestManager(t)

		const anchorBN uint64 = 12046239
		start := anchorBN - uint64(windowSize) + 1
		canonChain := buildTestChainHeaders(t, start, windowSize+confirmationSize+2, crypto.Sha3{7}, 1)
		anchor := canonChain[windowSize-1]
		nextCanon := canonChain[windowSize]
		setDefaultLastValidForTest(t, anchor.Number(), anchor.Hash())

		canonMap := make(map[uint64]blockquick.BlockHeader, len(canonChain))
		for _, bh := range canonChain {
			canonMap[bh.Number()] = bh
		}

		// Broken trailing relay fails to validate any new blocks (returns empty seq)
		// and previously would have looped forever or called resetBlockquickState.
		peak := anchorBN + uint64(windowSize) + 5

		attach := func(host string, id byte, latency time.Duration, hook func(string, ...interface{}) (interface{}, error)) *Client {
			c := NewClient(host, cm, cm.Config, cm.pool)
			c.latencySum = latency.Milliseconds()
			c.latencyCount = 1
			c.callContextHook = hook
			cm.srv.Call(func() {
				cm.clients = append(cm.clients, c)
				cm.clientMap[util.Address{id}] = c
			})
			t.Cleanup(func() { c.srv.Shutdown(0) })
			return c
		}

		var (
			mu         sync.Mutex
			callOrder  []string
			sawRunning bool
		)
		wrapHook := func(cHost string, inner func(string, ...interface{}) (interface{}, error)) func(string, ...interface{}) (interface{}, error) {
			return func(method string, args ...interface{}) (interface{}, error) {
				if method == "getblockpeak" {
					mu.Lock()
					callOrder = append(callOrder, cHost)
					if atomic.LoadUint32(&cm.rebuildingBlockquick) == 1 {
						sawRunning = true
					}
					mu.Unlock()
				}
				return inner(method, args...)
			}
		}

		// c1 is the broken trigger relay returning no new blocks.
		c1 := attach("diode://0x01@eu2.example:41046", 1, 10*time.Millisecond,
			wrapHook("diode://0x01@eu2.example:41046", newMockChainHook(canonMap, peak, nil)))
		// c2 and c3 are healthy relays serving canonical headers.
		c2 := attach("diode://0x02@eu1.example:41046", 2, 20*time.Millisecond,
			wrapHook("diode://0x02@eu1.example:41046", newMockChainHook(canonMap, anchorBN+confirmationSize+1, []uint64{nextCanon.Number()})))
		c3 := attach("diode://0x03@us1.example:41046", 3, 30*time.Millisecond,
			wrapHook("diode://0x03@us1.example:41046", newMockChainHook(canonMap, anchorBN+confirmationSize+1, []uint64{nextCanon.Number()})))

		for _, downgrade := range []bool{false, true} {
			cm.Config.BlockquickDowngrade = downgrade
			if downgrade {
				// Re-attach c1 so we exercise both -bqdowngrade=false and true.
				c1 = attach("diode://0x01@eu2-dg.example:41046", 4, 10*time.Millisecond,
					wrapHook("diode://0x01@eu2-dg.example:41046", newMockChainHook(canonMap, peak, nil)))
				cm.lastRebuildReason = ""
			}

			mu.Lock()
			callOrder = nil
			sawRunning = false
			mu.Unlock()

			cm.startGlobalBlockquickRebuild(c1, fmt.Sprintf("block 12046240/0xdead-%v", downgrade))

			// Wait for rebuild to finish and broken trailing client to be closed.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if atomic.LoadUint32(&cm.rebuildingBlockquick) == 0 && atomic.LoadUint32(&c1.closing) == 1 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if atomic.LoadUint32(&cm.rebuildingBlockquick) != 0 {
				t.Fatalf("downgrade=%v: expected cm.rebuildingBlockquick to clear after rebuild", downgrade)
			}
			if !sawRunning {
				t.Fatalf("downgrade=%v: expected cm.rebuildingBlockquick to be 1 during global rebuild", downgrade)
			}

			mu.Lock()
			gotOrder := append([]string(nil), callOrder...)
			mu.Unlock()
			wantOrder := []string{c2.host, c3.host, c1.host}
			if !reflect.DeepEqual(gotOrder, wantOrder) {
				t.Fatalf("downgrade=%v: rebuild call order = %v, want %v", downgrade, gotOrder, wantOrder)
			}
			if c2.bq == nil || c3.bq == nil {
				t.Fatalf("downgrade=%v: expected healthy clients to keep rebuilt windows (c2=%v c3=%v)", downgrade, c2.bq != nil, c3.bq != nil)
			}

			// Broken trailing client must be closed/detached.
			closeDeadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(closeDeadline) {
				if atomic.LoadUint32(&c1.closing) == 1 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if atomic.LoadUint32(&c1.closing) != 1 {
				t.Fatalf("downgrade=%v: expected broken trailing client %s to be closed", downgrade, c1.host)
			}

			// Good lastValid checkpoint must remain persisted.
			gotBN, gotHash, ok := loadStoredLastValid()
			if !ok {
				t.Fatalf("downgrade=%v: expected stored lastValid to remain persisted", downgrade)
			}
			wantBN, wantHash := c2.LastValid()
			if gotBN != wantBN || gotHash != wantHash {
				t.Fatalf("downgrade=%v: stored lastValid = (%d, %x), want (%d, %x)", downgrade, gotBN, gotHash, wantBN, wantHash)
			}
		}
	})
}

func TestGlobalBlockquickRebuildTrailingForkCannotOverwriteStoredLastValid(t *testing.T) {
	withTempDB(t, func() {
		cm := newRetryTestManager(t)

		const anchorBN uint64 = 12046239
		start := anchorBN - uint64(windowSize) + 1
		canonChain := buildTestChainHeaders(t, start, windowSize+2, crypto.Sha3{11}, 1)
		anchor := canonChain[windowSize-1]
		nextCanon := canonChain[windowSize]

		// Build a fork block at anchorBN+2 extending from nextCanon so cFork matches
		// primary's stored checkpoint (anchorBN+1) yet advances to a forked head.
		forkHead := newTestBlockHeader(t, nextCanon.Number()+1, nextCanon.Hash(), 777)
		// Also test a mismatched fork at anchorBN+1 gets rejected and closed.
		divergent := newTestBlockHeader(t, nextCanon.Number(), anchor.Hash(), 888)
		setDefaultLastValidForTest(t, anchor.Number(), anchor.Hash())

		canonMap := make(map[uint64]blockquick.BlockHeader, len(canonChain))
		forkMap := make(map[uint64]blockquick.BlockHeader, len(canonChain))
		divMap := make(map[uint64]blockquick.BlockHeader, len(canonChain))
		for _, bh := range canonChain {
			canonMap[bh.Number()] = bh
			forkMap[bh.Number()] = bh
			divMap[bh.Number()] = bh
		}
		forkMap[forkHead.Number()] = forkHead
		divMap[divergent.Number()] = divergent

		attach := func(host string, id byte, latency time.Duration, hook func(string, ...interface{}) (interface{}, error)) *Client {
			c := NewClient(host, cm, cm.Config, cm.pool)
			c.latencySum = latency.Milliseconds()
			c.latencyCount = 1
			c.callContextHook = hook
			cm.srv.Call(func() {
				cm.clients = append(cm.clients, c)
				cm.clientMap[util.Address{id}] = c
			})
			t.Cleanup(func() { c.srv.Shutdown(0) })
			return c
		}

		cPrimary := attach("diode://0x01@canon.example:41046", 1, 10*time.Millisecond,
			newMockChainHook(canonMap, anchorBN+confirmationSize+1, []uint64{nextCanon.Number()}))
		cFork := attach("diode://0x02@fork.example:41046", 2, 20*time.Millisecond,
			newMockChainHook(forkMap, forkHead.Number()+confirmationSize, []uint64{nextCanon.Number(), forkHead.Number()}))
		cDiv := attach("diode://0x03@divergent.example:41046", 3, 30*time.Millisecond,
			newMockChainHook(divMap, anchorBN+confirmationSize+1, []uint64{divergent.Number()}))

		cm.startGlobalBlockquickRebuild(cDiv, "block 12046240/0xfork")

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if atomic.LoadUint32(&cm.rebuildingBlockquick) == 0 && atomic.LoadUint32(&cDiv.closing) == 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if atomic.LoadUint32(&cm.rebuildingBlockquick) != 0 {
			t.Fatal("timed out waiting for rebuild")
		}
		if atomic.LoadUint32(&cDiv.closing) != 1 {
			t.Fatal("expected divergent trailing relay to be closed")
		}

		gotBN, gotHash, ok := loadStoredLastValid()
		if !ok {
			t.Fatal("expected stored lastValid")
		}
		wantBN, wantHash := cPrimary.LastValid()
		if gotBN != wantBN || gotHash != wantHash {
			t.Fatalf("stored lastValid = (%d, %x), want primary canonical (%d, %x)", gotBN, gotHash, wantBN, wantHash)
		}
		// cFork succeeded with allowResetStored=false and advanced to forkHead, yet stored lastValid stays canonical.
		forkBN, forkHash := cFork.LastValid()
		if forkBN != forkHead.Number() || forkHash != forkHead.Hash() {
			t.Fatalf("expected cFork window to reach forkHead (%d, %x), got (%d, %x)", forkHead.Number(), forkHead.Hash(), forkBN, forkHash)
		}
		if gotBN == forkHead.Number() || gotHash == forkHead.Hash() {
			t.Fatal("trailing forked relay overwrote canonical stored lastValid")
		}
	})
}

func TestGlobalBlockquickRebuildCooldownNonBlockingAndStableAtMax(t *testing.T) {
	cm := newRetryTestManager(t)
	base := time.Date(2026, 12, 28, 18, 55, 0, 0, time.UTC)
	now := base
	cm.rebuildNowFn = func() time.Time { return now }

	const reason = "block 12046240/0x0000126737"
	want := []time.Duration{
		0,
		15 * time.Second,
		30 * time.Second,
		60 * time.Second,
		2 * time.Minute,
		4 * time.Minute,
		5 * time.Minute,
		5 * time.Minute,
	}

	for i, exp := range want {
		if !cm.allowBlockquickRebuild(reason, now) {
			t.Fatalf("step %d at %v should be allowed", i, now)
		}
		got := cm.recordBlockquickRebuildDone(reason, now)
		if got != exp {
			t.Fatalf("step %d cooldown = %v, want %v", i, got, exp)
		}
		if exp > 0 {
			// Immediately before cooldown expiry must be rejected without blocking.
			if cm.allowBlockquickRebuild(reason, now.Add(exp-time.Millisecond)) {
				t.Fatalf("step %d should be skipped during cooldown", i)
			}
			// Advance to exact cooldown expiry — must stay at 5m instead of resetting to 0.
			now = now.Add(exp)
		} else {
			now = now.Add(time.Second)
		}
	}

	// Different reason bypasses cooldown immediately.
	if !cm.allowBlockquickRebuild("block 12046250/0xabcd", now.Add(time.Second)) {
		t.Fatal("new reason should not be blocked by previous reason cooldown")
	}

	// Same reason after full reset window elapses resets cooldown to 0.
	now = now.Add(blockquickRebuildCooldownReset)
	if !cm.allowBlockquickRebuild(reason, now) {
		t.Fatal("same reason after reset window should be allowed")
	}
	if got := cm.recordBlockquickRebuildDone(reason, now); got != 0 {
		t.Fatalf("post-reset cooldown = %v, want 0", got)
	}
}

func TestGlobalBlockquickRebuildStopsOnManagerStop(t *testing.T) {
	withTempDB(t, func() {
		cm := newRetryTestManager(t)
		attempts := make(chan struct{}, 1)
		cm.rebuildClientWindowFn = func(_ *Client, _ bool) error {
			select {
			case attempts <- struct{}{}:
			default:
			}
			return fmt.Errorf("always failing")
		}

		// Attach no clients so rebuild enters the retry timer wait immediately.
		cm.startGlobalBlockquickRebuild(nil, "stop-test")

		// Wait until rebuilding flag is active, then stop manager.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if atomic.LoadUint32(&cm.rebuildingBlockquick) == 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		cm.Stop()

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if atomic.LoadUint32(&cm.rebuildingBlockquick) == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("expected rebuild goroutine to exit promptly on cm.Stop()")
	})
}
