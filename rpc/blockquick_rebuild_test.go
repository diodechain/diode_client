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

func TestValidateAdjacentBlockHeaders(t *testing.T) {
	b38 := newTestBlockHeader(t, 12046238, crypto.Sha3{1}, 1)
	b39Orphan := newTestBlockHeader(t, 12046239, b38.Hash(), 2)
	b39Canon := newTestBlockHeader(t, 12046239, b38.Hash(), 3)
	b40Canon := newTestBlockHeader(t, 12046240, b39Canon.Hash(), 4)
	b41Canon := newTestBlockHeader(t, 12046241, b40Canon.Hash(), 5)

	tests := []struct {
		name    string
		blocks  []blockquick.BlockHeader
		wantErr string
	}{
		{
			name:   "empty",
			blocks: nil,
		},
		{
			name:   "contiguous canonical chain",
			blocks: []blockquick.BlockHeader{b38, b39Canon, b40Canon, b41Canon},
		},
		{
			name:   "legitimate blockquick jump across gap",
			blocks: []blockquick.BlockHeader{b38, b40Canon, b41Canon},
		},
		{
			name:    "split-brain adjacent orphan and canonical",
			blocks:  []blockquick.BlockHeader{b38, b39Orphan, b40Canon},
			wantErr: "block header chain mismatch at height 12046239",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAdjacentBlockHeaders(tc.blocks)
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

		attach := func(host string, id byte, latency time.Duration) *Client {
			c := NewClient(host, cm, cm.Config, cm.pool)
			c.latencySum = latency.Milliseconds()
			c.latencyCount = 1
			cm.srv.Call(func() {
				cm.clients = append(cm.clients, c)
				cm.clientMap[util.Address{id}] = c
			})
			t.Cleanup(func() { c.srv.Shutdown(0) })
			return c
		}

		c1 := attach("diode://0x01@eu2.example:41046", 1, 10*time.Millisecond)
		c2 := attach("diode://0x02@eu1.example:41046", 2, 20*time.Millisecond)
		c3 := attach("diode://0x03@us1.example:41046", 3, 30*time.Millisecond)

		const goodBN uint64 = 12046240
		win := buildMinimalTestWindow(t, goodBN)

		var (
			mu         sync.Mutex
			callOrder  []string
			sawRunning bool
			rebuilt    = make(map[string]bool)
			done       = make(chan struct{})
			once       sync.Once
		)

		cm.ensureBlockquickWindowFn = func(c *Client) error {
			mu.Lock()
			callOrder = append(callOrder, c.host)
			if c1.isRebuildingBlockquick() {
				sawRunning = true
			}
			mu.Unlock()

			if c == c1 {
				// Simulate a stale/broken relay resetting stored lastValid on failure.
				if err := resetLastValid(); err != nil {
					return err
				}
				once.Do(func() { close(done) })
				return fmt.Errorf("block header chain mismatch at height 12046239")
			}

			// Simulate healthy relay populating window and persisting good lastValid.
			if err := c.callTimeout(func() { c.bq = win }); err != nil {
				return err
			}
			c.storeLastValid()

			mu.Lock()
			rebuilt[c.host] = true
			mu.Unlock()
			return nil
		}

		cm.startGlobalBlockquickRebuild(c1, "block 12046240/0xdead")

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for global blockquick rebuild")
		}

		// Wait for rebuilding flag to clear.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if atomic.LoadUint32(&cm.rebuildingBlockquick) == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if atomic.LoadUint32(&cm.rebuildingBlockquick) != 0 {
			t.Fatal("expected cm.rebuildingBlockquick to clear after rebuild")
		}
		if c1.isRebuildingBlockquick() {
			t.Fatal("expected trigger client isRebuildingBlockquick() to be false after rebuild")
		}
		if !sawRunning {
			t.Fatal("expected trigger client isRebuildingBlockquick() to be true during global rebuild")
		}

		wantOrder := []string{c2.host, c3.host, c1.host}
		if !reflect.DeepEqual(callOrder, wantOrder) {
			t.Fatalf("rebuild call order = %v, want %v", callOrder, wantOrder)
		}
		if !rebuilt[c2.host] || !rebuilt[c3.host] {
			t.Fatalf("expected both healthy clients to be rebuilt, got %v", rebuilt)
		}

		// Good lastValid checkpoint must survive c1's failure and resetLastValid().
		gotBN, gotHash, ok := loadStoredLastValid()
		if !ok {
			t.Fatal("expected stored lastValid to remain persisted after trailing client failure")
		}
		wantBN, wantHash := c2.LastValid()
		if gotBN != wantBN || gotHash != wantHash {
			t.Fatalf("stored lastValid = (%d, %x), want (%d, %x)", gotBN, gotHash, wantBN, wantHash)
		}
	})
}

func buildMinimalTestWindow(t *testing.T, endBlock uint64) *blockquick.Window {
	t.Helper()
	headers := make([]blockquick.BlockHeader, 0, windowSize)
	start := endBlock - uint64(windowSize) + 1
	prev := crypto.Sha3{9}
	for i := uint64(0); i < uint64(windowSize); i++ {
		bh := newTestBlockHeader(t, start+i, prev, int64(i+1))
		headers = append(headers, bh)
		prev = bh.Hash()
	}
	win, err := blockquick.New(headers, windowSize)
	if err != nil {
		t.Fatalf("blockquick.New: %v", err)
	}
	return win
}

func TestGlobalBlockquickRebuildCooldownBackoff(t *testing.T) {
	cm := newRetryTestManager(t)
	base := time.Date(2026, 12, 28, 18, 55, 0, 0, time.UTC)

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
		got := cm.nextBlockquickRebuildCooldown(reason, base.Add(time.Duration(i)*time.Second))
		if got != exp {
			t.Fatalf("step %d cooldown = %v, want %v", i, got, exp)
		}
	}

	// Different reason resets cooldown immediately.
	if got := cm.nextBlockquickRebuildCooldown("block 12046250/0xabcd", base.Add(10*time.Second)); got != 0 {
		t.Fatalf("new reason cooldown = %v, want 0", got)
	}

	// Same reason after reset window elapses resets cooldown to 0.
	if got := cm.nextBlockquickRebuildCooldown("block 12046250/0xabcd", base.Add(10*time.Second+blockquickRebuildCooldownReset)); got != 0 {
		t.Fatalf("post-reset cooldown = %v, want 0", got)
	}
}
