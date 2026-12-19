package rpc

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/util"
)

// Regression: relay drop must close the local SOCKS socket so ssh-proxy/OpenSSH
// observe EOF instead of hanging forever.
func TestConnectedPortCloseUnblocksLocalReader(t *testing.T) {
	prev := config.AppConfig
	defer func() { config.AppConfig = prev }()

	cfg := &config.Config{Debug: true}
	logger, err := config.NewLogger(cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	cfg.Logger = &logger
	config.AppConfig = cfg

	pool := NewPool()
	client := NewClient("127.0.0.1:1", nil, cfg, pool)

	local, peer := net.Pipe()
	defer peer.Close()

	port := NewConnectedPort(1, "ref1", util.Address{1}, client, 22)
	port.Conn = local

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := peer.Read(buf)
		readErr <- err
	}()

	// Ensure the peer is blocked in Read before we close.
	time.Sleep(20 * time.Millisecond)

	if err := port.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected read error after ConnectedPort.Close, got nil")
		}
		if err != io.EOF && err != io.ErrClosedPipe {
			// net.Pipe may surface either; any unblock-with-error is success.
			t.Logf("reader unblocked with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("local reader still blocked after ConnectedPort.Close")
	}
}

func TestDataPoolClosePortsUnblocksLocalReader(t *testing.T) {
	prev := config.AppConfig
	defer func() { config.AppConfig = prev }()

	cfg := &config.Config{Debug: true}
	logger, err := config.NewLogger(cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	cfg.Logger = &logger
	config.AppConfig = cfg

	pool := NewPool()
	client := NewClient("127.0.0.1:1", nil, cfg, pool)

	local, peer := net.Pipe()
	defer peer.Close()

	port := NewConnectedPort(1, "ref2", util.Address{2}, client, 22)
	port.Conn = local
	pool.SetPort(client.GetDeviceKey(port.Ref), port)

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := peer.Read(buf)
		readErr <- err
	}()

	time.Sleep(20 * time.Millisecond)

	// Same path Client.Close uses when a relay connection drops.
	pool.ClosePorts(client)

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected read error after ClosePorts, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("local reader still blocked after DataPool.ClosePorts")
	}
}

func TestConnectedPortCloseDrainsBufferedData(t *testing.T) {
	prev := config.AppConfig
	defer func() { config.AppConfig = prev }()

	cfg := &config.Config{Debug: true}
	logger, err := config.NewLogger(cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	cfg.Logger = &logger
	config.AppConfig = cfg

	pool := NewPool()
	client := NewClient("127.0.0.1:1", nil, cfg, pool)

	local, peer := net.Pipe()
	defer peer.Close()

	port := NewConnectedPort(1, "ref3", util.Address{3}, client, 80)
	port.Conn = local

	payload := bytes.Repeat([]byte("0123456789abcdef"), 16*1024) // 256 KB
	if err := port.SendLocal(payload); err != nil {
		t.Fatalf("SendLocal: %v", err)
	}

	readDone := make(chan struct{})
	var received []byte
	var readErr error
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, err := peer.Read(buf)
			if n > 0 {
				received = append(received, buf[:n]...)
				time.Sleep(time.Millisecond)
			}
			if err != nil {
				readErr = err
				return
			}
		}
	}()

	// Close immediately while the slow reader has barely started draining.
	if err := port.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for buffered drain (got %d/%d bytes)", len(received), len(payload))
	}

	if readErr != io.EOF {
		t.Fatalf("expected EOF after draining buffered data, got %v", readErr)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("received %d/%d bytes or content mismatch", len(received), len(payload))
	}
}

func TestConnectedPortCloseAfterSendLocalEmptyBufferUnblocksReader(t *testing.T) {
	prev := config.AppConfig
	defer func() { config.AppConfig = prev }()

	cfg := &config.Config{Debug: true}
	logger, err := config.NewLogger(cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	cfg.Logger = &logger
	config.AppConfig = cfg

	pool := NewPool()
	client := NewClient("127.0.0.1:1", nil, cfg, pool)

	local, peer := net.Pipe()
	defer peer.Close()

	port := NewConnectedPort(1, "ref4", util.Address{4}, client, 80)
	port.Conn = local

	if err := port.SendLocal([]byte("hi")); err != nil {
		t.Fatalf("SendLocal: %v", err)
	}

	buf := make([]byte, 16)
	n, err := peer.Read(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("initial read = (%q, %v), want (\"hi\", nil)", string(buf[:n]), err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := peer.Read(buf)
		readErr <- err
	}()

	time.Sleep(20 * time.Millisecond)

	if err := port.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-readErr:
		if err != io.EOF && err != io.ErrClosedPipe {
			t.Fatalf("expected EOF after closing empty drained port, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("local reader still blocked after ConnectedPort.Close")
	}
}
