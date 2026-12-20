// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1
package rpc

import (
	"strings"
	"testing"
	"time"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/util"
)

func newRetryTestManager(t *testing.T, addrs ...string) *ClientManager {
	t.Helper()
	prevConfig := config.AppConfig
	cfg := &config.Config{Debug: true, RemoteRPCAddrs: config.StringValues(addrs)}
	logger, _ := config.NewLogger(cfg)
	cfg.Logger = &logger
	config.AppConfig = cfg
	cm := NewClientManager(cfg)
	t.Cleanup(func() {
		cm.Stop()
		_ = logger.Close()
		config.AppConfig = prevConfig
	})
	return cm
}

func TestHostConnectRetryBackoff(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)

	host := "diode://0xdead@down.example:41046"
	cm.srv.Call(func() {
		if !cm.hostConnectRetryReady(host) {
			t.Fatal("new host should be ready")
		}
		cm.recordHostConnectFailure(host)
		if cm.hostConnectRetryReady(host) {
			t.Fatal("host should be in backoff after failure")
		}
		state := cm.hostConnectRetries[host]
		if state == nil || state.retryAfter.Before(time.Now()) {
			t.Fatal("expected retryAfter in the future")
		}
		first := state.retryAfter
		cm.recordHostConnectFailure(host)
		second := cm.hostConnectRetries[host].retryAfter
		if !second.After(first) {
			t.Fatalf("expected backoff to increase, first=%v second=%v", first, second)
		}
		cm.clearHostConnectRetry(host)
		if !cm.hostConnectRetryReady(host) {
			t.Fatal("host should be ready after clear")
		}
	})
}

func TestShortLivedRelaySessionAllowsOneImmediateRetry(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)
	host := "diode://0xdead@flaky.example:41046"

	cm.srv.Call(func() {
		cm.noteHostSessionEnded(host, true, time.Now())
		if !cm.hostConnectRetryReady(host) {
			t.Fatal("first short session should allow an immediate retry")
		}
		if cm.hostConnectRetries[host] == nil || cm.hostConnectRetries[host].shortLived != 1 {
			t.Fatalf("shortLived = %#v", cm.hostConnectRetries[host])
		}

		cm.noteHostSessionEnded(host, true, time.Now())
		if cm.hostConnectRetryReady(host) {
			t.Fatal("second short session should enter connect backoff")
		}
		firstRetryAt := cm.hostConnectRetries[host].retryAfter

		cm.noteHostConnected(host)
		if !cm.hostConnectRetryReady(host) {
			t.Fatal("noteHostConnected should clear retryAfter")
		}
		if cm.hostConnectRetries[host] == nil || cm.hostConnectRetries[host].shortLived != 1 {
			t.Fatalf("noteHostConnected should preserve shortLived, got %#v", cm.hostConnectRetries[host])
		}

		cm.noteHostSessionEnded(host, true, time.Now())
		if cm.hostConnectRetryReady(host) {
			t.Fatal("subsequent short session should re-enter connect backoff")
		}
		state := cm.hostConnectRetries[host]
		if state == nil || state.backoff.Attempt() < 2 || !state.retryAfter.After(firstRetryAt) {
			t.Fatalf("expected escalated backoff after repeat short session, got %#v", state)
		}

		cm.noteHostSessionEnded(host, true, time.Now().Add(-relaySessionMin))
		if !cm.hostConnectRetryReady(host) || cm.hostConnectRetries[host] != nil {
			t.Fatal("stable session should clear host backoff")
		}
	})
}

func TestShortLivedRelaySessionClearsStaleRetryAfter(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)
	host := "diode://0xdead@race.example:41046"

	cm.srv.Call(func() {
		// Simulate a concurrent dial failure setting retryAfter while another
		// client for the same host is connected (shortLived is still 0).
		cm.recordHostConnectFailure(host)
		if cm.hostConnectRetryReady(host) {
			t.Fatal("expected host to be in backoff after dial failure")
		}

		cm.noteHostSessionEnded(host, true, time.Now())
		if !cm.hostConnectRetryReady(host) {
			t.Fatalf("first short session should clear stale retryAfter, got %#v", cm.hostConnectRetries[host])
		}
		state := cm.hostConnectRetries[host]
		if state == nil || state.shortLived != 1 {
			t.Fatalf("expected shortLived=1, got %#v", state)
		}

		// A subsequent short session must re-enter backoff.
		cm.noteHostSessionEnded(host, true, time.Now())
		if cm.hostConnectRetryReady(host) {
			t.Fatal("second short session should re-enter connect backoff")
		}
	})
}

func TestDetachClientIsIdempotentAcrossCloseAndTerminate(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)
	cm.targetClients = 1

	attachConnectedClient := func(host string, nodeID util.Address, connectedAt time.Time) (*Client, <-chan struct{}) {
		client := NewClient(host, cm, cm.Config, cm.pool)
		terminated := make(chan struct{})
		client.srv.Terminate = func() {
			cm.detachClient(client)
			close(terminated)
		}
		cm.srv.Call(func() {
			client.connectedAt = connectedAt
			cm.clients = append(cm.clients, client)
			cm.clientMap[nodeID] = client
		})
		return client, terminated
	}

	stableHost := "diode://0x1111@stable.example:41046"
	stableID := util.Address{1}
	stableClient, stableDone := attachConnectedClient(stableHost, stableID, time.Now().Add(-relaySessionMin))
	stableClient.Close()
	<-stableDone

	cm.srv.Call(func() {
		if !cm.hostConnectRetryReady(stableHost) || cm.hostConnectRetries[stableHost] != nil {
			t.Fatalf("stable session double detach should not enter backoff: %#v", cm.hostConnectRetries[stableHost])
		}
	})

	flakyHost := "diode://0x2222@flaky.example:41046"
	flakyID := util.Address{2}
	flakyClient, flakyDone := attachConnectedClient(flakyHost, flakyID, time.Now())
	flakyClient.Close()
	<-flakyDone

	cm.srv.Call(func() {
		state := cm.hostConnectRetries[flakyHost]
		if !cm.hostConnectRetryReady(flakyHost) {
			t.Fatalf("first short session double detach should allow immediate retry: %#v", state)
		}
		if state == nil || state.shortLived != 1 {
			t.Fatalf("expected shortLived=1, got %#v", state)
		}
	})
}

func TestConnectRespectsHostBackoff(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)
	host := "diode://0xdead@backoff.example:41046"
	nodeID := util.Address{3}

	cm.srv.Call(func() {
		cm.recordHostConnectFailure(host)
	})

	client, err := cm.connect(nodeID, host)
	if client != nil {
		t.Fatalf("expected nil client during backoff, got %v", client)
	}
	if err == nil || !strings.Contains(err.Error(), "in connect backoff") {
		t.Fatalf("expected connect backoff error, got %v", err)
	}

	cm.srv.Call(func() {
		if req := cm.waitingNode[nodeID]; req != nil {
			t.Fatalf("expected no leaked waitingNode entry, got %#v", req)
		}
	})
}

func TestConnectReturnsErrorWhenWaiterFails(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t)
	host := "diode://0x2222@example.invalid:41046"
	nodeID := util.Address{4}
	dummy := NewClient(host, cm, cm.Config, cm.pool)
	t.Cleanup(func() {
		cm.srv.Call(func() {
			delete(cm.waitingNode, nodeID)
		})
		dummy.srv.Shutdown(0)
	})

	cm.srv.Call(func() {
		cm.waitingNode[nodeID] = &nodeRequest{host: host, client: dummy}
	})

	type result struct {
		client *Client
		err    error
	}
	resCh := make(chan result, 1)
	go func() {
		c, err := cm.connect(nodeID, host)
		resCh <- result{client: c, err: err}
	}()

	deadline := time.Now().Add(2 * time.Second)
	triggered := false
	for time.Now().Before(deadline) {
		cm.srv.Call(func() {
			if req := cm.waitingNode[nodeID]; req != nil && len(req.waiting) == 1 {
				req.waiting[0].ReRun()
				triggered = true
			}
		})
		if triggered {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !triggered {
		t.Fatal("failed to observe waiting entry in connect()")
	}

	select {
	case res := <-resCh:
		if res.client != nil {
			t.Fatalf("expected nil client on waiter failure, got %v", res.client)
		}
		if res.err == nil || !strings.Contains(res.err.Error(), "connection failed") {
			t.Fatalf("expected connection failed error, got %v", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connect() timed out waiting for ReRun")
	}
}

func TestDoSelectNextHostSkipsBackoff(t *testing.T) {
	// Not parallel: mutates global config.AppConfig (same pattern as client_manager_getdefault_test.go).
	cm := newRetryTestManager(t, "host-a", "host-b")
	cm.targetClients = 2

	cm.srv.Call(func() {
		cm.recordHostConnectFailure("host-a")
		got := cm.doSelectNextHost()
		if got != "host-b" {
			t.Fatalf("expected host-b, got %q", got)
		}
		cm.recordHostConnectFailure("host-b")
		got = cm.doSelectNextHost()
		if got != "" {
			t.Fatalf("expected no host while all are in backoff, got %q", got)
		}
	})
}
