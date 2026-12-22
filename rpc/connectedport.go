// Diode Network client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1

// Package rpc ConnectedPort has been turned into an actor
// https://www.gophercon.co.uk/videos/2016/an-actor-model-in-go/
// Ensure all accesses are wrapped in port.cmdChan <- func() { ... }
package rpc

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/zap"
	"github.com/dominicletz/genserver"
)

const (
	localBufferChunk         = packetLimit
	defaultDrainWriteTimeout = 30 * time.Second
)

type ConnectedPort struct {
	srv *genserver.GenServer

	isCopying        bool
	Ref              string
	TargetDeviceName string
	Protocol         int
	PortNumber       int
	SrcPortNumber    int
	DeviceID         Address
	UDPAddr          net.Addr
	Conn             net.Conn
	client           *Client
	remoteErr        error
	localErr         error
	host             string

	closeWhenEmpty    bool
	drainWriteTimeout time.Duration
	localBuffer       bytes.Buffer
	bufferLock        sync.Mutex
	bufferCond        *sync.Cond
	bufferRunning     bool
	bufferDone        chan struct{}
	closedFlag        uint32
}

func (port *ConnectedPort) drainTimeout() time.Duration {
	if port.drainWriteTimeout > 0 {
		return port.drainWriteTimeout
	}
	return defaultDrainWriteTimeout
}

func closeConnGraceful(conn net.Conn, timeout time.Duration) {
	if e2e, ok := conn.(*E2EConn); ok {
		_ = e2e.CloseGraceful(timeout)
		return
	}
	_ = conn.Close()
}

// New returns a new connected port
func NewConnectedPort(requestId int64, ref string, deviceID Address, client *Client, portNumber int) *ConnectedPort {
	host, _ := client.Host()
	port := &ConnectedPort{Ref: ref, DeviceID: deviceID, client: client, PortNumber: portNumber, srv: genserver.New("Port"), host: host}
	port.bufferCond = sync.NewCond(&port.bufferLock)
	port.Log().Debug("%d: Open port %p", requestId, port)
	port.srv.Terminate = func() {
		port.Log().Debug("%d: Close port %p", requestId, port)
		port.remoteErr = io.EOF
		port.client = nil
	}
	if !config.AppConfig.LogDateTime {
		port.srv.DeadlockCallback = nil
	}
	return port
}

func (port *ConnectedPort) bufferRunner(conn net.Conn, done chan struct{}) {
	defer close(done)
	readBuffer := make([]byte, localBufferChunk)
	closeWhenEmpty := 0
	activeConn := conn
	if activeConn == nil {
		return
	}
	// Always close the captured local conn when this runner exits so SOCKS /
	// ProxyCommand readers observe EOF even if port.Conn was already cleared.
	defer func() {
		if activeConn == nil {
			return
		}
		if port.localErr == nil {
			closeConnGraceful(activeConn, port.drainTimeout())
			return
		}
		_ = activeConn.Close()
	}()

	for port.localErr == nil {
		port.bufferLock.Lock()
		for port.localBuffer.Len() == 0 && port.localErr == nil {
			if port.closeWhenEmpty {
				closeWhenEmpty++
				if closeWhenEmpty >= 2 {
					port.bufferLock.Unlock()
					return
				}
				port.bufferLock.Unlock()
				// Trailing SendLocal may still arrive after Close(); grace once.
				time.Sleep(10 * time.Millisecond)
				port.bufferLock.Lock()
				continue
			}
			port.bufferCond.Wait()
		}
		if port.localErr != nil {
			port.bufferLock.Unlock()
			break
		}
		if port.localBuffer.Len() == 0 {
			port.bufferLock.Unlock()
			continue
		}
		r, err := port.localBuffer.Read(readBuffer)
		// Prefer the live Conn; after close() clears it, keep flushing on the
		// captured conn until this runner exits and defer-closes it.
		if port.Conn != nil {
			activeConn = port.Conn
		}
		writeConn := activeConn
		draining := port.closeWhenEmpty
		port.bufferLock.Unlock()
		if err != nil && err != io.EOF {
			port.localErr = err
			break
		}
		if r == 0 {
			continue
		}
		if writeConn == nil {
			break
		}
		if draining {
			_ = writeConn.SetWriteDeadline(time.Now().Add(port.drainTimeout()))
		}
		n, err := writeConn.Write(readBuffer[:r])
		if err != nil {
			port.localErr = err
			break
		}
		if n != r {
			port.localErr = fmt.Errorf("write was only partial (%v/%v)", n, r)
			break
		}
	}
	port.Log().Debug("Stopped writer buffer: %v", port.localErr)
}

// GetDeviceKey returns this ports key
func (port *ConnectedPort) GetDeviceKey() (key string) {
	port.srv.Call(func() {
		key = port.client.GetDeviceKey(port.Ref)
	})
	return
}

// SendRemote sends the data north-bound into the diode network
func (port *ConnectedPort) SendRemote(data []byte) (err error) {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > packetLimit {
			chunk = data[:packetLimit]
		}
		data = data[len(chunk):]

		port.srv.Call(func() {
			if port.remoteErr != nil {
				err = port.remoteErr
				return
			}

			var call *Call
			call, err = port.client.CastContext(port, "portsend", port.Ref, chunk)
			if err == nil {
				go func() {
					port.client.waitResponse(call)
				}()
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Shutdown the connection of port
func (port *ConnectedPort) Shutdown() {
	if port == nil {
		return
	}
	port.srv.Call(func() { port.close() })
	port.srv.Shutdown(10 * time.Second)
}

// Same as Shutdown() but issues the close async
func (port *ConnectedPort) Close() error {
	if port == nil {
		return nil
	}
	port.srv.Cast(func() { port.close() })
	port.srv.Shutdown(10 * time.Second)
	return nil
}

func (port *ConnectedPort) close() {
	if port.closed() {
		return
	}
	atomic.StoreUint32(&port.closedFlag, 1)
	if port.remoteErr == nil {
		port.remoteErr = io.EOF
	}
	if port.client != nil {
		if port.Conn != nil {
			port.client.pool.UnregisterConnectionPeer(port.Conn.LocalAddr().String())
		}
		deviceKey := port.client.GetDeviceKey(port.Ref)
		port.client.pool.SetPort(deviceKey, nil)
		// send portclose request and channel
		port.client.CastPortClose(port.Ref)
	}
	port.bufferLock.Lock()
	conn := port.Conn
	started := port.bufferRunning
	port.closeWhenEmpty = true
	port.bufferCond.Broadcast()
	port.Conn = nil
	port.bufferLock.Unlock()
	if conn == nil {
		return
	}
	if started {
		// Bound any in-flight write if the local peer stops reading while draining.
		_ = conn.SetWriteDeadline(time.Now().Add(port.drainTimeout()))
		return
	}
	// Close the local socket immediately when no bufferRunner was started so
	// SOCKS / ssh-proxy readers observe EOF on relay drop without hanging.
	// When bufferRunner is running, it drains localBuffer first and closes conn.
	_ = conn.Close()
}

// Closed returns true if this has been closed
func (port *ConnectedPort) Closed() (closed bool) {
	return atomic.LoadUint32(&port.closedFlag) != 0
}

func (port *ConnectedPort) closed() bool {
	return port == nil || port.Conn == nil
}

// SendLocal sends the data south-bound to the device
func (port *ConnectedPort) SendLocal(data []byte) (err error) {
	if atomic.LoadUint32(&port.closedFlag) != 0 {
		return io.EOF
	}

	port.bufferLock.Lock()
	if port.closeWhenEmpty || port.remoteErr != nil {
		err = port.remoteErr
		if err == nil {
			err = io.EOF
		}
	} else if port.Conn == nil {
		err = fmt.Errorf("connection not yet open")
	} else {
		port.localBuffer.Write(data)
		if !port.bufferRunning {
			port.bufferRunning = true
			done := make(chan struct{})
			port.bufferDone = done
			conn := port.Conn
			go port.bufferRunner(conn, done)
		}
		port.bufferCond.Signal()
	}
	port.bufferLock.Unlock()
	if err != nil {
		port.Close()
	}
	return err
}

// Copy copies data from the local connection to the rpc until end
func (port *ConnectedPort) Copy() {
	done := make(chan struct{})
	port.srv.Cast(func() {
		if port.isCopying {
			port.Log().Warn("Port Copy() called twice")
			done <- struct{}{}
			return
		}
		if port.Conn == nil {
			port.Log().Warn("Port Copy(): port not open")
			done <- struct{}{}
			return
		}
		conn := port.Conn
		port.isCopying = true
		go func() {
			buf := make([]byte, packetLimit)
			_, _ = io.CopyBuffer(&remoteWriter{port}, struct{ io.Reader }{conn}, buf)
			port.Close()
			done <- struct{}{}
		}()
	})
	<-done
	port.Shutdown()
	port.bufferLock.Lock()
	bufferDone := port.bufferDone
	port.bufferLock.Unlock()
	if bufferDone != nil {
		<-bufferDone
	}
}

// ClientLocalAddr returns the local address of the connected client
func (port *ConnectedPort) ClientLocalAddr() (addr net.Addr) {
	port.srv.Call(func() { addr = port.client.s.LocalAddr() })
	return
}

// UpgradeTLSClient upgrades the connection to be TLS
func (port *ConnectedPort) UpgradeTLSClient() (err error) {
	port.srv.Call(func() {
		err = port.upgradeTLS(func(e2e *E2EServer) error { return e2e.InternalClientConnect() })
	})
	return
}

// UpgradeTLSServer upgrades the connection to be TLS
func (port *ConnectedPort) UpgradeTLSServer() (err error) {
	port.srv.Call(func() {
		err = port.upgradeTLS(func(e2e *E2EServer) error { return e2e.InternalServerConnect() })
	})
	return
}

func (port *ConnectedPort) upgradeTLS(fn func(*E2EServer) error) error {
	if port.client == nil {
		err := fmt.Errorf("aborting TLS upgrade during client shutdown")
		port.Log().Error("Failed to tunnel openssl client: %v", err.Error())
		return err
	}
	port.bufferLock.Lock()
	oldConn := port.Conn
	port.bufferLock.Unlock()
	e2eServer := port.NewE2EServer(oldConn, port.DeviceID, port.client.pool)
	err := fn(e2eServer)
	if err != nil {
		port.Log().Error("Failed to tunnel openssl client: %v", err.Error())
		return err
	}
	port.bufferLock.Lock()
	port.Conn = NewE2EConn(e2eServer)
	port.bufferLock.Unlock()
	return nil
}

func (port *ConnectedPort) AwaitTLS() {
	if e2eConn, ok := port.Conn.(*E2EConn); ok {
		e2eConn.AwaitHandshake()
	}
}

func (port *ConnectedPort) Log() *config.Logger {
	return config.AppConfig.Logger.With(
		zap.String("via", port.host),
		zap.String("dst", port.DeviceID.HexString()),
	)
}
