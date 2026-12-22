package rpc

import (
	"bytes"
	"io"
	"net"
	"sync"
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

func TestConnectedPortCloseDrainingStalledPeerTimesOut(t *testing.T) {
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

	port := NewConnectedPort(1, "ref5", util.Address{5}, client, 80)
	port.drainWriteTimeout = 100 * time.Millisecond
	port.Conn = local

	// Write >64 KB with no reader so bufferRunner blocks on writeConn.Write.
	if err := port.SendLocal(bytes.Repeat([]byte("x"), 128*1024)); err != nil {
		t.Fatalf("SendLocal: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	if err := port.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Wait past the 100ms drainWriteTimeout without reading from peer, ensuring
	// the stalled runner timed out and closed the local socket on its own.
	time.Sleep(180 * time.Millisecond)

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := peer.Read(buf)
		readErr <- err
	}()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected read error after stalled drain timeout, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled draining port did not close before timeout")
	}
}

func TestE2EConnCloseGracefulDrainsBeforeClosingRemote(t *testing.T) {
	pipeClient, pipeServer := net.Pipe()
	remoteLocal, remotePeer := net.Pipe()
	defer remotePeer.Close()

	e2e := &E2EServer{
		remoteConn: remoteLocal,
		localConn:  pipeClient,
		doneCh:     make(chan struct{}),
		openCond:   sync.NewCond(&sync.Mutex{}),
	}
	conn := NewE2EConn(e2e).(*E2EConn)

	// Simulate E2E tunnel draining buffered tail into remoteConn after pipeClient closes.
	tail := []byte("decrypted-tail")
	go func() {
		buf := make([]byte, 16)
		_, _ = pipeServer.Read(buf) // waits for CloseGraceful to close pipeClient
		time.Sleep(40 * time.Millisecond)
		_, _ = remoteLocal.Write(tail)
		e2e.Close()
	}()

	readDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(remotePeer)
		readDone <- data
	}()

	if err := conn.CloseGraceful(time.Second); err != nil {
		t.Fatalf("CloseGraceful: %v", err)
	}

	select {
	case got := <-readDone:
		if !bytes.Equal(got, tail) {
			t.Fatalf("got %q, want %q", got, tail)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for E2EConn remote flush")
	}

	// Verify CloseGraceful forces e2eServer.Close() when doneCh never closes.
	pipeClient2, pipeServer2 := net.Pipe()
	defer pipeServer2.Close()
	remoteLocal2, remotePeer2 := net.Pipe()
	defer remotePeer2.Close()

	e2e2 := &E2EServer{
		remoteConn: remoteLocal2,
		localConn:  pipeClient2,
		doneCh:     make(chan struct{}),
		openCond:   sync.NewCond(&sync.Mutex{}),
	}
	conn2 := NewE2EConn(e2e2).(*E2EConn)
	start := time.Now()
	if err := conn2.CloseGraceful(80 * time.Millisecond); err != nil {
		t.Fatalf("CloseGraceful timeout: %v", err)
	}
	if !e2e2.Closed() {
		t.Fatal("expected e2eServer to be closed after CloseGraceful timeout")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("CloseGraceful took too long: %v", time.Since(start))
	}
}

func TestConnectedPortCopyWaitsForGracefulDrain(t *testing.T) {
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

	pipeClient, pipeServer := net.Pipe()
	remoteLocal, remotePeer := net.Pipe()
	defer remotePeer.Close()

	e2e := &E2EServer{
		remoteConn: remoteLocal,
		localConn:  pipeClient,
		doneCh:     make(chan struct{}),
		openCond:   sync.NewCond(&sync.Mutex{}),
	}
	port := NewConnectedPort(1, "ref6", util.Address{6}, client, 80)
	port.Conn = NewE2EConn(e2e)

	// Send bytes through SendLocal, then trigger graceful drain with a delayed tail write.
	tail := []byte("final-decrypted-bytes")
	if err := port.SendLocal([]byte("payload")); err != nil {
		t.Fatalf("SendLocal: %v", err)
	}

	tailDelivered := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		_, _ = pipeServer.Read(buf) // reads "payload"
		_, _ = pipeServer.Read(buf) // waits for CloseGraceful to close pipeClient
		time.Sleep(60 * time.Millisecond)
		_, _ = remoteLocal.Write(tail)
		close(tailDelivered)
		e2e.Close()
	}()

	go func() {
		_, _ = io.ReadAll(remotePeer)
	}()

	copyDone := make(chan struct{})
	go func() {
		port.Copy()
		close(copyDone)
	}()

	time.Sleep(20 * time.Millisecond)
	if err := port.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	<-copyDone
	select {
	case <-tailDelivered:
	default:
		t.Fatal("ConnectedPort.Copy returned before E2E graceful drain delivered tail")
	}
}

type halfClosedRemoteConn struct {
	net.Conn
}

func (c halfClosedRemoteConn) Read([]byte) (int, error) {
	return 0, io.EOF
}

func TestE2EServerCopyConnectionsWaitsForDownloadWhenDraining(t *testing.T) {
	sslLocal, sslPeer := net.Pipe()
	remoteLocal, remotePeer := net.Pipe()
	defer sslPeer.Close()
	defer remotePeer.Close()

	e2e := &E2EServer{draining: 1}
	copyDone := make(chan struct{})
	go func() {
		// Read on halfClosedRemoteConn immediately returns io.EOF (uploadDone fires first).
		e2e.copyConnections(sslLocal, halfClosedRemoteConn{remoteLocal})
		close(copyDone)
	}()

	tail := []byte("tail-after-upload-eof")
	readDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(remotePeer)
		readDone <- data
	}()

	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = sslPeer.Write(tail)
		_ = sslPeer.Close()
	}()

	select {
	case got := <-readDone:
		if !bytes.Equal(got, tail) {
			t.Fatalf("got %q, want %q", got, tail)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for download tail")
	}

	select {
	case <-copyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("copyConnections did not return after download EOF")
	}
}

func TestSendRemoteChunking(t *testing.T) {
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
	defer client.Close()

	var mu sync.Mutex
	var frameSizes []int
	client.cm.SendCallPtr = func(c *Call) error {
		mu.Lock()
		frameSizes = append(frameSizes, c.data.Len())
		mu.Unlock()
		c.response <- true
		return nil
	}

	port := NewConnectedPort(1, "ref-chunk", util.Address{7}, client, 80)

	cases := []struct {
		name      string
		size      int
		wantCalls int
	}{
		{name: "exact_packet_limit", size: packetLimit, wantCalls: 1},
		{name: "one_chunk_plus_tail", size: 65536, wantCalls: 2},
		{name: "multi_chunk", size: 140000, wantCalls: 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			frameSizes = nil
			mu.Unlock()

			if err := port.SendRemote(make([]byte, tc.size)); err != nil {
				t.Fatalf("SendRemote(%d): %v", tc.size, err)
			}

			mu.Lock()
			got := append([]int(nil), frameSizes...)
			mu.Unlock()

			if len(got) != tc.wantCalls {
				t.Fatalf("SendRemote(%d) sent %d calls, want %d (sizes=%v)", tc.size, len(got), tc.wantCalls, got)
			}
			for i, n := range got {
				if n == 0 || n > packetLimit+1024 {
					t.Fatalf("chunk %d encoded size = %d out of expected bounds", i, n)
				}
			}
		})
	}
}
