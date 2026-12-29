// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1

package rpc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/edge"
	"github.com/diodechain/diode_client/util"
	"golang.org/x/net/publicsuffix"
)

var (
	defaultMode      = "rw"
	domainPattern    = regexp.MustCompile(`^(.+)\.(diode|diode\.link|diode\.ws)(:[\d]+)?$`)
	subdomainPattern = regexp.MustCompile(`^([rws]{1,3}-)?(0x[A-Fa-f0-9]{40}|[A-Za-z0-9][A-Za-z0-9-]{5,30}?)(-[^0][\d]+)?$`)

	errAddrType = errors.New("socks addr type not supported")
	errVer      = errors.New("socks version not supported")
	errCmd      = errors.New("socks only support connect command")
	localhost   = "localhost"
)

const (
	socksVer4                  = 0x04
	socksVer5                  = 0x05
	socksCmdConnect            = 0x01
	socksCmdUDP                = 0x03
	socksRepSuccess            = 0x00
	socksRepServerFailed       = 0x01
	socksRepNotAllowed         = 0x02
	socksRepNetworkUnreachable = 0x03
	socksRepHostUnreachable    = 0x04
	socksRepRefused            = 0x05
	socksRepTTLExpired         = 0x06
	stackBufferSize            = 2048
)

// Config is SOCKS server configuration for one rpc.Server instance.
//
// EnableSocks vs config.EnableSocksServer (CLI -socksd / DB socksd):
//   - EnableSocksServer: operator wants the app-wide shared SOCKS proxy on
//     cfg.SocksServerAddr() (default 127.0.0.1:1080). Reconcile sets
//     EnableSocks = EnableSocksServer on dio.socksServer.
//   - EnableSocks: this instance must bind local TCP/UDP listeners on Addr.
//     Independent of other Server instances. SSH uses a separate Server with
//     EnableSocks true and Addr 127.0.0.1:0 (ephemeral port); it must not reuse
//     dio.socksServer or flip EnableSocksServer.
//
// Dial/connectDevice works without listeners when EnableSocks is false.
type Config struct {
	// EnableSocks starts TCP/UDP listeners on Addr for this instance only.
	EnableSocks     bool
	Addr            string
	ProxyServerAddr string
	Fallback        string
	EnableProxy     bool
	FleetAddr       Address
	Blocklists      map[Address]bool
	Blockdomains    map[string]bool
	Allowlists      map[Address]bool
}

// Bind keeps track if existing binds
type Bind struct {
	def config.Bind
	tcp net.Listener
	udp net.PacketConn
}

// Server is the only instances of the Socks Server
type Server struct {
	datapool      *DataPool
	clientManager *ClientManager
	resolver      *Resolver
	Config        Config
	logger        *config.Logger

	netMu    sync.RWMutex
	listener net.Listener
	udpconn  net.PacketConn

	closeCh chan struct{}
	bindsMu sync.RWMutex
	binds   []Bind
	cd      sync.Once
}

func (socksServer *Server) Addr() net.Addr {
	if socksServer == nil {
		return nil
	}
	socksServer.netMu.RLock()
	defer socksServer.netMu.RUnlock()
	if socksServer.listener == nil {
		return nil
	}
	return socksServer.listener.Addr()
}

type DeviceError struct {
	err error
}

func (deviceError DeviceError) Error() string {
	return fmt.Sprintf("This device is offline - %v", deviceError.err)
}

func handshake(conn net.Conn) (version int, url string, err error) {
	const (
		idVer = 0
	)

	buf := make([]byte, 263)
	if _, err = io.ReadFull(conn, buf[0:2]); err != nil {
		return
	}

	switch buf[idVer] {
	case socksVer5:
		version = 5
		url, err = handShake5(conn, buf)
	case socksVer4:
		version = 4
		url, err = handShake4(conn, buf)
	default:
		err = errVer
	}
	return
}

// handShake4 only support SOCKS4A
func handShake4(conn net.Conn, buf []byte) (url string, err error) {
	const (
		idCmd = 1
	)

	if buf[idCmd] > 0x03 || buf[idCmd] == 0x00 {
		err = errCmd
		return
	}

	if buf[idCmd] != socksCmdConnect { //  only support CONNECT mode
		err = errCmd
		return
	}

	if _, err = io.ReadFull(conn, buf[0:6]); err != nil {
		return
	}

	portBytes := buf[0:2]
	port := binary.BigEndian.Uint16(portBytes)

	ip := buf[2:6]
	if ip[0] != 0 || ip[1] != 0 || ip[2] != 0 || ip[3] == 0 {
		err = errVer
		return
	}

	_, err = readString(conn, buf)
	if err != nil {
		return
	}
	host, err := readString(conn, buf)
	if err != nil {
		return
	}

	url = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(int(port)))
	return
}

func readString(conn net.Conn, buf []byte) (string, error) {
	length := 0
	for {
		_, err := io.ReadFull(conn, buf[length:length+1])
		if err != nil {
			return "", err
		}
		length++
		if length >= len(buf) {
			return "", fmt.Errorf("string too long")
		}
		if buf[length-1] == 0 {
			// Finished reading
			return string(buf[:length-1]), nil
		}
	}
}

func handShake5(conn net.Conn, buf []byte) (url string, err error) {
	const (
		idNmethod = 1
	)

	nmethod := int(buf[idNmethod]) //  client support auth mode
	msgLen := nmethod + 2          //  auth msg length
	if msgLen == 2 {               // handshake done, common case
		// do nothing, jump directly to send confirmation
	} else { // has more methods to read, rare case
		if _, err = io.ReadFull(conn, buf[2:msgLen]); err != nil {
			return
		}
	}
	/*
		X'00' NO AUTHENTICATION REQUIRED
		X'01' GSSAPI
		X'02' USERNAME/PASSWORD
		X'03' to X'7F' IANA ASSIGNED
		X'80' to X'FE' RESERVED FOR PRIVATE METHODS
		X'FF' NO ACCEPTABLE METHODS
	*/
	// send confirmation: version 5, no authentication required
	_, err = conn.Write([]byte{socksVer5, 0})
	if err != nil {
		return
	}

	const (
		idVer   = 0
		idCmd   = 1
		idType  = 3 // address type index
		idIP0   = 4 // ip address start index
		idDmLen = 4 // domain address length index
		idDm0   = 5 // domain address start index

		typeIPv4 = 1 // type is ipv4 address
		typeDm   = 3 // type is domain address
		typeIPv6 = 4 // type is ipv6 address

		lenIPv4   = 3 + 1 + net.IPv4len + 2 // 3(ver+cmd+rsv) + 1addrType + ipv4 + 2port
		lenIPv6   = 3 + 1 + net.IPv6len + 2 // 3(ver+cmd+rsv) + 1addrType + ipv6 + 2port
		lenDmBase = 3 + 1 + 1 + 2           // 3 + 1addrType + 1addrLen + 2port, plus addrLen
	)

	// read till we get possible domain length field
	if _, err = io.ReadFull(conn, buf[0:idDmLen+1]); err != nil {
		return
	}

	// check version and cmd
	if buf[idVer] != socksVer5 {
		err = errVer
		return
	}

	/*
		CONNECT X'01'
		BIND X'02'
		UDP ASSOCIATE X'03'
	*/

	if buf[idCmd] > 0x03 || buf[idCmd] == 0x00 {
		err = errCmd
		return
	}

	// read target address
	reqLen := -1
	switch buf[idType] {
	case typeIPv4:
		err = fmt.Errorf("socks5 IPv4 not supported (only domain names)")
		return
	case typeIPv6:
		err = fmt.Errorf("socks5 IPv6 not supported (only domain names)")
		return
	case typeDm: // domain name
		reqLen = int(buf[idDmLen]) + lenDmBase
	default:
		err = errAddrType
		return
	}

	if buf[idCmd] == socksCmdUDP { // UDP associate requests
		tcpAddr := conn.LocalAddr().(*net.TCPAddr)
		writeSocksReturn(conn, socksVer5, conn.LocalAddr(), tcpAddr.Port)
		return
	}

	if buf[idCmd] != socksCmdConnect { //  only support CONNECT mode
		err = errCmd
		return
	}

	if reqLen == 2 {
		// common case, do nothing
	} else { // rare case
		if _, err = io.ReadFull(conn, buf[5:reqLen]); err != nil {
			return
		}
	}

	host := string(buf[idDm0 : idDm0+buf[idDmLen]])
	port := binary.BigEndian.Uint16(buf[idDm0+buf[idDmLen] : idDm0+buf[idDmLen]+2])
	url = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(int(port)))
	return
}

func isDiodeHost(host string) bool {
	if rawHost, ok := splitRawAddressHost(host); ok {
		return isDiodeAddress(rawHost)
	}
	subdomainPort := domainPattern.FindStringSubmatch(host)
	return len(subdomainPort) == 4
}

func splitRawAddressHost(host string) (string, bool) {
	if isDiodeAddress(host) {
		return host, true
	}
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		rawHost := host[:idx]
		if isDiodeAddress(rawHost) {
			return rawHost, true
		}
	}
	return "", false
}

func isDiodeAddress(host string) bool {
	_, err := util.DecodeAddress(host)
	return err == nil
}

// formatConnectCandidateErrors collapses duplicate connection errors. A single
// unique message is printed without brackets; multiple unique messages use "[a b]".
func formatConnectCandidateErrors(errs []error) string {
	seen := make(map[string]struct{})
	unique := make([]string, 0, len(errs))
	for _, e := range errs {
		if e == nil {
			continue
		}
		msg := e.Error()
		if _, dup := seen[msg]; dup {
			continue
		}
		seen[msg] = struct{}{}
		unique = append(unique, msg)
	}
	switch len(unique) {
	case 0:
		return "[]"
	case 1:
		return unique[0]
	default:
		return "[" + strings.Join(unique, " ") + "]"
	}
}

func (socksServer *Server) doConnectDevice(requestId int64, deviceName string, port int, protocol int, mode string, retry int) (conn *ConnectedPort, err error) {
	// Define portname
	var portName string
	if protocol == config.UDPProtocol {
		portName = fmt.Sprintf("udp:%d", port)
	} else if protocol == config.TLSProtocol {
		portName = fmt.Sprintf("tls:%d", port)
	} else {
		portName = fmt.Sprintf("tcp:%d", port)
	}

	// TODO: This works when connections are already open, but fails
	// when another connection got "just" closed (e.g. within a second)
	// we might need to add some kind of memory here
	stickyPort := socksServer.datapool.FindOpenPort(deviceName)
	if stickyPort != nil && stickyPort.client != nil && !stickyPort.client.Closed() {
		socksServer.logger.Debug("%d: Opening using sticky port data %v for %v", requestId, string(stickyPort.DeviceID.Hex()), deviceName)
		conn, err = doCreatePort(stickyPort.client, stickyPort.DeviceID, port, portName, mode, requestId)
		if err != nil {
			socksServer.logger.Error("%d: sticky doCreatePort() failed: %v", requestId, err)
		} else {
			return conn, nil
		}
	}

	// This is double checked in some cases, but it does not hurt since
	// ResolveDevice internally caches
	var devices []*edge.DeviceTicket
	devices, err = socksServer.resolver.ResolveDevice(deviceName, true)
	if err != nil {
		// Errors are fatal such as 'deviceName' is not an address
		// or 'deviceName' is not on the allow list. In latter case caching
		// might delay the time until an allowance recognized
		return nil, err
	}

	if len(devices) == 0 {
		err = fmt.Errorf("%d: empty device list", requestId)
	}

	type candidate struct {
		deviceID  util.Address
		serverIDs []util.Address
	}

	connectedClients := socksServer.clientManager.ClientsByLatency()
	socksServer.logger.Debug("%d: Found %d connected clients", requestId, len(connectedClients))
	connectedIDs := make([]util.Address, 0, len(connectedClients))
	for _, client := range connectedClients {
		if client == nil {
			continue
		}
		connectedIDs = append(connectedIDs, client.serverID)
	}

	// Get max ports once before the loop
	maxPorts := config.AppConfig.GetMaxPortsPerDevice()

	candidates := make([]candidate, 0)
	for _, device := range devices {
		var deviceID Address
		deviceID, err = device.DeviceAddress()
		if err != nil {
			socksServer.logger.Error("%d: DeviceAddress() failed: %v", requestId, err)
			continue
		}

		// Rate limit: don't create more than MaxPortsPerDevice concurrent connection attempts to the same device
		// If maxPorts is 0, it means unlimited
		if maxPorts > 0 {
			activePorts := socksServer.datapool.CountActivePortsForDevice(deviceID)
			if activePorts >= maxPorts {
				socksServer.logger.Debug("%d: Too many active ports (%d) for device %s, skipping", requestId, activePorts, deviceID.HexString())
				continue
			}
		}

		serverIDs := ticketRelayHints(device)
		for _, serverID := range serverIDs {
			socksServer.logger.Debug("Found device %s on server %s", deviceID.HexString(), serverID.HexString())
		}
		cache := socksServer.datapool.GetCacheDevice(deviceID)
		if cache != nil {
			for _, serverID := range cache.serverIDs {
				serverIDs = appendAddressIfNotExists(serverIDs, serverID)
			}
		}

		for _, connectedID := range connectedIDs {
			serverIDs = appendAddressIfNotExists(serverIDs, connectedID)
		}

		candidates = append(candidates, candidate{deviceID, serverIDs})
	}

	pendingRelays := make([]util.Address, 0)
	pendingSeen := make(map[util.Address]bool)
	getClient := socksServer.clientManager.GetClient
	startBackground := socksServer.clientManager.StartConnectBackground
	for _, candidate := range candidates {
		for _, target := range orderedRelayTargets(getClient, candidate.serverIDs) {
			if target.Client == nil {
				trackPendingRelay(&pendingRelays, pendingSeen, getClient, startBackground, target.NodeID)
			}
		}
	}

	ports := make(chan *ConnectedPort, 1)
	var (
		failedErrors   []error
		failedErrorsMu sync.Mutex
	)
	var wg sync.WaitGroup
	maxConcurrency := make(chan struct{}, 4)

	for _, candidate := range candidates {
		wg.Add(1)
		go func(deviceID Address, serverIDs []util.Address) {
			defer func() {
				wg.Done()
				<-maxConcurrency
			}()
			maxConcurrency <- struct{}{}
			targets := orderedRelayTargets(getClient, serverIDs)
			createPort := func(client *Client) (*ConnectedPort, error) {
				return doCreatePort(client, deviceID, port, portName, mode, requestId)
			}
			waitRelay := func(nodeID util.Address) (*Client, error) {
				return socksServer.clientManager.GetClientOrConnect(nodeID)
			}

			conn, tryErrors := tryPortOpenOnRelays(targets, startBackground, waitRelay, createPort)
			if conn != nil {
				select {
				case ports <- conn:
					cache := socksServer.datapool.GetCacheDevice(deviceID)
					var newCache *DeviceCache
					successServerID := conn.client.serverID
					if cache != nil {
						newCache = &DeviceCache{
							deviceTicket: cache.deviceTicket,
							serverIDs:    appendAddressIfNotExists(append([]util.Address(nil), cache.serverIDs...), successServerID),
						}
					} else {
						newCache = &DeviceCache{deviceTicket: nil, serverIDs: appendAddressIfNotExists(make([]util.Address, 0), successServerID)}
					}
					socksServer.datapool.SetCacheDevice(deviceID, newCache)
					return
				default:
					conn.Shutdown()
					return
				}
			}

			if len(tryErrors) > 0 {
				failedErrorsMu.Lock()
				failedErrors = append(failedErrors, tryErrors...)
				failedErrorsMu.Unlock()
			}
		}(candidate.deviceID, candidate.serverIDs)
	}

	go func() {
		wg.Wait()
		close(ports)
	}()

	connPort, ok := <-ports
	if ok && connPort != nil {
		return connPort, nil
	}

	failedErrorsMu.Lock()
	errorList := failedErrors
	failedErrorsMu.Unlock()
	errSummary := formatConnectCandidateErrors(errorList)
	msg := fmt.Sprintf("doConnectDevice() for '%v' failed with %v candidates: %s", deviceName, len(candidates), errSummary)

	for _, device := range devices {
		deviceID, _ := device.DeviceAddress()
		// If connecting to this device has failed clear the cached
		// device ticket before trying again
		socksServer.datapool.SetCacheDevice(deviceID, nil)
	}

	if retry > 0 {
		return socksServer.doConnectDevice(requestId, deviceName, port, protocol, mode, retry-1)
	}

	socksServer.logger.Error(msg)
	if _, ok := err.(RPCError); ok {
		return nil, HttpError{404, DeviceError{err}}
	}
	return nil, HttpError{500, errors.New(msg)}
}

func appendAddressIfNotExists(slice []util.Address, address util.Address) []util.Address {
	for _, a := range slice {
		if a == address {
			return slice
		}
	}
	return append(slice, address)
}

func doCreatePort(client *Client, deviceID Address, port int, portName string, mode string, requestId int64) (conn *ConnectedPort, err error) {
	if client == nil {
		err = fmt.Errorf("doCreatePort(): nil client for device %s", deviceID.HexString())
		return
	}
	if client.pool == nil {
		err = fmt.Errorf("doCreatePort(): nil datapool for device %s", deviceID.HexString())
		return
	}
	// Rate limit: check if we're allowed to create another connection attempt
	// This prevents connection storms when many attempts fail quickly
	pool := client.pool
	if !pool.IncrementConnectionAttempt(deviceID) {
		err = fmt.Errorf("too many connection attempts to device %s", deviceID.HexString())
		return
	}
	defer pool.DecrementConnectionAttempt(deviceID)

	var portOpen *edge.PortOpen
	portOpen, err = client.PortOpen(deviceID, port, portName, mode)
	if err != nil {
		return
	}
	if portOpen == nil {
		err = fmt.Errorf("portopen returned nil for device %s", deviceID.HexString())
		return
	}
	if portOpen != nil && portOpen.Err != nil {
		err = portOpen.Err
		return
	}
	portOpen.PortNumber = port
	conn = NewConnectedPort(requestId, portOpen.Ref, deviceID, client, port)
	return conn, nil
}

func (socksServer *Server) connectDevice(deviceName string, port int, protocol int, mode string, fn func(*ConnectedPort) (net.Conn, error)) (*ConnectedPort, error) {
	return socksServer.connectDeviceFrom(deviceName, port, protocol, mode, "", fn)
}

func (socksServer *Server) connectDeviceFrom(deviceName string, port int, protocol int, mode string, remoteAddr string, fn func(*ConnectedPort) (net.Conn, error)) (*ConnectedPort, error) {
	if protocol == config.TLSProtocol && strings.Contains(mode, "s") {
		protocol = config.TCPProtocol
	}

	requestID := rand.Int63()
	if remoteAddr != "" {
		socksServer.logger.Debug("%d: New request for %v from %v", requestID, deviceName, remoteAddr)
	} else {
		socksServer.logger.Debug("%d: New request for %v", requestID, deviceName)
	}
	connPort, err := socksServer.doConnectDevice(requestID, deviceName, port, protocol, mode, 1)

	if err != nil {
		if connPort != nil {
			connPort.Shutdown()
		}
		return nil, err
	}
	connPort.TargetDeviceName = deviceName
	deviceKey := connPort.GetDeviceKey()

	conn, err := fn(connPort)
	if err != nil || conn == nil {
		connPort.Shutdown()
		return nil, err
	}

	connPort.Conn = conn

	// if protocol == config.TLSProtocol || protocol == config.UDPProtocol {
	if protocol == config.TLSProtocol {
		err := connPort.UpgradeTLSClient()
		if err != nil {
			socksServer.logger.Error("Failed to tunnel openssl client: %v", err.Error())
			connPort.Shutdown()
			return nil, err
		}
		// connPort.Conn = NewLoggingConnRef("e2e", connPort.Conn, conn)
	}

	socksServer.datapool.SetPort(deviceKey, connPort)
	return connPort, nil
}

func writeSocksError(conn net.Conn, ver int, err byte) {
	socksVer := byte(ver)
	conn.Write([]byte{socksVer, err})
}

func writeSocksReturn(conn net.Conn, ver int, addr net.Addr, port int) {
	tcpAddr := addr.(*net.TCPAddr)
	if ver == 4 {
		conn.Write([]byte{4, 0x5A, byte(port>>8) & 0xff, byte(port & 0xff), 0, 0, 0, 1})
		return
	}

	rep := make([]byte, 256)
	rep[0] = byte(ver)
	rep[1] = socksRepSuccess // success
	rep[2] = 0x00            //RSV

	// IP
	var ip net.IP
	if tcpAddr.IP.Equal(tcpAddr.IP.To4()) {
		ip = tcpAddr.IP.To4()
		rep[3] = 0x01
	} else {
		ip = tcpAddr.IP.To16()
		rep[3] = 0x04
	}

	pindex := 4
	for _, b := range ip {
		rep[pindex] = b
		pindex++
	}
	rep[pindex] = byte((port >> 8) & 0xff)
	rep[pindex+1] = byte(port & 0xff)
	conn.Write(rep[0 : pindex+2])
}

func (socksServer *Server) pipeFallback(conn net.Conn, ver int, host string) {
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			socksServer.logger.Error("panic pipeFallback %s: %v\n%s", conn.RemoteAddr().String(), err, buf)
		}
	}()
	dialCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if socksServer.closeCh != nil {
		go func() {
			select {
			case <-socksServer.closeCh:
				cancel()
			case <-dialCtx.Done():
			}
		}()
	}
	remoteConn, err := dialFallbackHost(dialCtx, host)
	if err != nil {
		socksServer.logger.Error("Failed to connect host %v: %v", host, err)
		if errors.Is(err, errFallbackDisallowed) {
			writeSocksError(conn, ver, socksRepRefused)
		} else {
			writeSocksError(conn, ver, socksRepNetworkUnreachable)
		}
		return
	}
	defer remoteConn.Close()

	port := remoteConn.RemoteAddr().(*net.TCPAddr).Port
	writeSocksReturn(conn, ver, remoteConn.LocalAddr(), port)
	tunnel := NewTunnel(conn, remoteConn)
	tunnel.Copy()
}

var errFallbackDisallowed = errors.New("proxy to disallowed address is not allowed")

const maxFallbackDialCandidates = 8

func isDisallowedFallbackIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 0 {
		return true
	}
	return false
}

func dialFallbackHost(parentCtx context.Context, h string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		return nil, err
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("invalid fallback host %q", h)
	}
	ctx, cancel := context.WithTimeout(parentCtx, 20*time.Second)
	defer cancel()

	lookupCtx, lookupCancel := context.WithTimeout(ctx, 10*time.Second)
	ipAddrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	lookupCancel()
	if err != nil {
		return nil, err
	}
	if len(ipAddrs) == 0 {
		return nil, fmt.Errorf("host not found")
	}

	var v4, v6 []net.IP
	for _, ia := range ipAddrs {
		if isDisallowedFallbackIP(ia.IP) {
			return nil, errFallbackDisallowed
		}
		if ip4 := ia.IP.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else {
			v6 = append(v6, ia.IP)
		}
	}

	ordered := append(v4, v6...)
	if len(ordered) > maxFallbackDialCandidates {
		ordered = ordered[:maxFallbackDialCandidates]
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ordered {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (socksServer *Server) pipeSocksThenClose(conn net.Conn, ver int, deviceID string, port int, mode string) {
	connPort, err := socksServer.connectDeviceFrom(deviceID, port, config.TLSProtocol, mode, conn.RemoteAddr().String(), func(connPort *ConnectedPort) (net.Conn, error) {
		writeSocksReturn(conn, ver, connPort.ClientLocalAddr(), port)
		return conn, nil
	})

	if err == nil {
		connPort.Copy()
		return
	}

	socksServer.logger.Error("Failed to connectDevice(%v): %v", deviceID, err.Error())
	writeSocksError(conn, ver, socksRepNetworkUnreachable)
}

func parseHost(host string) (isWS bool, mode string, deviceID string, port int, err error) {
	mode = defaultMode
	strPort := "80"
	if rawHost, ok := splitRawAddressHost(host); ok {
		deviceID = rawHost
		if idx := strings.LastIndex(host, ":"); idx != -1 && idx > len(rawHost)-1 {
			strPort = host[idx+1:]
		}
		port, err = strconv.Atoi(strPort)
		return
	}
	sh := strings.Split(host, ":")
	if len(sh) > 1 {
		host = sh[0]
		strPort = sh[1]
	}

	suffix, icann := publicsuffix.PublicSuffix(host)
	// check whether domain is managed by ICANN (usually top level domain)
	if !icann && suffix != "diode" {
		err = fmt.Errorf("domain is not top a level domain %s (%s)", host, suffix)
		return
	}

	var domain string
	domain, err = publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return
	}

	isWS = strings.EqualFold(domain, "diode.ws")
	zone := zoneLabel(domain, suffix)
	if len(host) == len(domain) {
		deviceID = zone
		port, err = strconv.Atoi(strPort)
		return
	}
	sub := host[0 : len(host)-len(domain)-1]

	if isDiodeZone(domain) {
		// The label next to the Diode suffix is the BNS name.
		if idx := strings.LastIndex(sub, "."); idx >= 0 {
			sub = sub[idx+1:]
		}
		modeHostPort := subdomainPattern.FindStringSubmatch(sub)
		if len(modeHostPort) != 4 {
			err = fmt.Errorf("subdomain pattern not supported %v", sub)
			return
		}
		if len(modeHostPort[1]) > 0 {
			mode = modeHostPort[1]
			mode = mode[:len(mode)-1]
		}
		deviceID = modeHostPort[2]
		if len(modeHostPort[3]) > 0 {
			strPort = modeHostPort[3][1:]
		}
		port, err = strconv.Atoi(strPort)
		return
	}

	// Custom zone: deviceID stays the registrable BNS name. Prefix labels are
	// resolved later from PX: properties on that name.
	labels := strings.Split(sub, ".")
	_, edgeMode, edgePort, splitErr := splitEdgeLabel(labels[0])
	if splitErr != nil {
		err = splitErr
		return
	}
	if edgeMode != "" {
		mode = edgeMode
	}
	deviceID = zone
	if edgePort != "" {
		strPort = edgePort
	}
	port, err = strconv.Atoi(strPort)
	return
}

func isDiodeZone(domain string) bool {
	switch strings.ToLower(domain) {
	case "diode.link", "diode", "diode.ws":
		return true
	default:
		return false
	}
}

func zoneLabel(domain, suffix string) string {
	return strings.ToLower(domain[:len(domain)-len(suffix)-1])
}

// customPrefixLabels returns the lowercased prefix labels under a custom zone.
// Apex names return the zone and an empty label list. Diode names return ok=false.
func customPrefixLabels(host string) (labels []string, zone string, ok bool) {
	if _, raw := splitRawAddressHost(host); raw {
		return nil, "", false
	}
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if !icann && suffix != "diode" {
		return nil, "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || isDiodeZone(domain) || len(host) <= len(domain) {
		if err == nil && !isDiodeZone(domain) {
			return nil, zoneLabel(domain, suffix), err == nil && len(host) <= len(domain)
		}
		return nil, "", false
	}
	sub := host[:len(host)-len(domain)-1]
	parts := strings.Split(sub, ".")
	name, _, _, err := splitEdgeLabel(parts[0])
	if err != nil {
		return nil, "", false
	}
	parts[0] = name
	for i := range parts {
		parts[i] = strings.ToLower(parts[i])
	}
	return parts, zoneLabel(domain, suffix), true
}

var (
	edgeModePrefix = regexp.MustCompile(`^([rws]{1,3})-(.+)$`)
	edgePortSuffix = regexp.MustCompile(`^(.+)-([1-9][0-9]*)$`)
)

func splitEdgeLabel(label string) (name, mode, port string, err error) {
	label = strings.ToLower(label)
	if m := edgeModePrefix.FindStringSubmatch(label); m != nil {
		mode = m[1]
		label = m[2]
	}
	if m := edgePortSuffix.FindStringSubmatch(label); m != nil {
		label = m[1]
		port = m[2]
	}
	if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		err = fmt.Errorf("subdomain pattern not supported %s", label)
		return
	}
	name = label
	return
}

func (socksServer *Server) handleSocksConnection(conn net.Conn) {
	defer conn.Close()

	ver, host, err := handshake(conn)
	if err != nil {
		socksServer.logger.Error("Handshake failed %v", err)
		return
	}
	if host == "" {
		// UDP associate request returns an empty host
		return
	}
	if !isDiodeHost(host) {
		if socksServer.Config.Fallback == "localhost" {
			socksServer.pipeFallback(conn, ver, host)
		} else {
			socksServer.logger.Error("Target not a diode host %v", host)
			writeSocksError(conn, ver, socksRepRefused)
		}
		return
	}

	isWS, mode, deviceID, port, err := parseHost(host)
	if err != nil {
		socksServer.logger.Error("Failed to parse host %v", err)
		return
	}
	if !isWS {
		socksServer.pipeSocksThenClose(conn, ver, deviceID, port, mode)
	} else {
		socksServer.logger.Error("Couldn't forward socks connection")
		writeSocksError(conn, ver, socksRepNotAllowed)
	}
}

func (socksServer *Server) startSocksListeners() error {
	if socksServer.Closed() {
		return nil
	}

	socksServer.logger.Info("Start socks server %s", socksServer.Config.Addr)
	tcp, err := net.Listen("tcp", socksServer.Config.Addr)
	if err != nil {
		return err
	}
	socksServer.netMu.Lock()
	socksServer.listener = tcp
	socksServer.netMu.Unlock()

	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				if socksServer.Closed() {
					return
				}
				// Check whether error is temporary
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					delayTime := 5 * time.Millisecond
					socksServer.logger.Warn("socks: Accept error %v, retry in %v", err, delayTime)
					time.Sleep(delayTime)
					continue
				}

				socksServer.logger.Error(err.Error())
				socksServer.stopSocksListeners()
				return
			}
			go socksServer.handleSocksConnection(conn)
		}
	}()

	udp, err := net.ListenPacket("udp", socksServer.Config.Addr)
	if err != nil {
		socksServer.stopSocksListeners()
		return err
	}
	socksServer.netMu.Lock()
	socksServer.udpconn = udp
	socksServer.netMu.Unlock()

	go func() {
		buf := make([]byte, 2048)
		for {
			if socksServer.Closed() {
				return
			}
			err := socksServer.handleUDP(udp, buf)
			if err != nil && socksServer.Closed() {
				return
			}
		}
	}()
	return nil
}

func (socksServer *Server) stopSocksListeners() {
	socksServer.netMu.Lock()
	defer socksServer.netMu.Unlock()
	if socksServer.listener != nil {
		socksServer.listener.Close()
		socksServer.listener = nil
	}
	if socksServer.udpconn != nil {
		socksServer.udpconn.Close()
		socksServer.udpconn = nil
	}
}

// Start ensures local SOCKS listeners are running when Config.EnableSocks is set.
// Shared socksd uses reconcile + EnableSocksServer; one-off SSH uses a private
// Server with EnableSocks true and Addr 127.0.0.1:0 (see cmd/diode/ssh.go).
func (socksServer *Server) Start() error {
	if socksServer.Closed() {
		return nil
	}

	if socksServer.Config.EnableSocks {
		socksServer.netMu.Lock()
		already := socksServer.listener != nil && socksServer.udpconn != nil
		socksServer.netMu.Unlock()
		if already {
			// SetConfig already started listeners for a newly constructed server
			// (see NewSocksServer); starting again would bind the same address twice.
			return nil
		}
		return socksServer.startSocksListeners()
	}

	return nil
}

func (socksServer *Server) handleUDP(udpconn net.PacketConn, packet []byte) error {
	n, addr, err := udpconn.ReadFrom(packet)
	if err != nil {
		// Closing the UDP socket during SOCKS shutdown (e.g. diode ssh exit)
		// unblocks ReadFrom with a closed-connection error; treat like bind Accept.
		if socksServer.Closed() || errors.Is(err, net.ErrClosed) || isClosedNetworkConnError(err) {
			return err
		}
		socksServer.logger.Error("handleUDP error: %v", err)
		return err
	}

	packet = packet[:n]

	// Compare reference at: https://tools.ietf.org/html/rfc1928
	// Chapter: 7. Procedure for UDP-based clients
	const (
		idRsv   = 0
		idFrag  = 2
		idType  = 3 // address type index
		idDmLen = 4 // domain address length index
		idDm0   = 5 // domain address start index

		typeIPv4 = 1 // type is ipv4 address
		typeDm   = 3 // type is domain address
		typeIPv6 = 4 // type is ipv6 address
	)

	if len(packet) <= idDmLen {
		socksServer.logger.Error("handleUDP error: too short")
		return nil
	}

	if packet[idFrag] != 0 {
		socksServer.logger.Error("handleUDP error: UDP frag %v not yet implemented", packet[idFrag])
		return nil
	}

	// Read target address
	dmLen := -1
	switch packet[idType] {
	case typeIPv4:
		socksServer.logger.Error("handleUDP error: IPv4 not supported (only domain names)")
		return nil
	case typeIPv6:
		socksServer.logger.Error("handleUDP error: IPv6 not supported (only domain names)")
		return nil
	case typeDm: // domain name
		dmLen = int(packet[idDmLen])
	default:
		socksServer.logger.Error("handleUDP error: Non supported protocol %v", packet[idType])
		return nil
	}

	if len(packet) <= idDm0+dmLen+3 {
		socksServer.logger.Error("handleUDP error: too short #2")
		return nil
	}

	host := string(packet[idDm0 : idDm0+dmLen])
	portBytes := packet[idDm0+dmLen : idDm0+dmLen+2]
	port := int(binary.BigEndian.Uint16(portBytes))
	data := packet[idDm0+dmLen+2:]

	// Finished parsing packet
	isWS, mode, deviceID, _, err := parseHost(host)
	if err != nil {
		socksServer.logger.Error("handleUDP error: Failed to parse %s %v", host, err)
		return nil
	}

	if isWS {
		socksServer.logger.Error("handleUDP error: WS is not supported")
		return nil
	}

	socksServer.forwardUDP(udpconn, addr, deviceID, port, mode, data)
	return nil
}

func (socksServer *Server) forwardUDP(pconn net.PacketConn, raddr net.Addr, deviceName string, port int, mode string, data []byte) {
	connPort := socksServer.datapool.FindUDPPort(raddr)
	if connPort != nil {
		bs := make([]byte, 4)
		binary.LittleEndian.PutUint32(bs, uint32(len(data)))
		err := connPort.SendRemote(append(bs, data...))
		if err != nil {
			socksServer.logger.Error("forwardUDP error: PortSend(): %v", err)
		}
		return
	}

	// Preparing a response channel
	conn := NewUDPReplyConn(pconn, raddr)
	var err error
	connPort, err = socksServer.connectDevice(deviceName, port, config.UDPProtocol, mode, func(connPort2 *ConnectedPort) (net.Conn, error) {
		connPort2.UDPAddr = raddr
		return conn, nil
	})

	if err == nil {
		go func() {
			connPort.AwaitTLS()
			bs := make([]byte, 4)
			binary.LittleEndian.PutUint32(bs, uint32(len(data)))
			err := connPort.SendRemote(append(bs, data...))
			if err != nil {
				socksServer.logger.Error("forwardUDP error: PortSend(): %v", err)
			}
		}()
		go func() {
			connPort.Copy()
			conn.Close()
		}()
		return
	}
	if httpErr, ok := err.(HttpError); ok {
		socksServer.logger.Error("forwardUDP error: connectDevice(): %v", httpErr.Error())
	}
	conn.Close()
}

func (socksServer *Server) SetBinds(bindDefs []config.Bind) {
	socksServer.bindsMu.Lock()
	defer socksServer.bindsMu.Unlock()

	newBinds := make([]Bind, 0, len(bindDefs))

	// Build the new bind set, reusing existing listeners where possible.
	// For fixed LocalPort, reuse when the full config.Bind matches.
	// For auto (LocalPort == 0), reuse by target and protocol so periodic
	// config sync does not close and reopen auto-binds on new ephemeral ports.
	for _, def := range bindDefs {
		newBind := Bind{def: def}
		if def.LocalPort != 0 {
			for _, existing := range socksServer.binds {
				if existing.def == def {
					newBind.tcp = existing.tcp
					newBind.udp = existing.udp
					break
				}
			}
		} else {
			for _, existing := range socksServer.binds {
				if existing.def.To == def.To && existing.def.ToPort == def.ToPort && existing.def.Protocol == def.Protocol {
					newBind.def.LocalPort = existing.def.LocalPort
					newBind.tcp = existing.tcp
					newBind.udp = existing.udp
					break
				}
			}
		}
		newBinds = append(newBinds, newBind)
	}

	// Stop binds that are no longer present in the new configuration
	// before starting new ones to avoid "address already in use" errors
	// when reusing local ports for different remote targets.
	for _, oldBind := range socksServer.binds {
		keep := false
		for _, newBind := range newBinds {
			if newBind.def == oldBind.def {
				keep = true
				break
			}
		}
		if !keep {
			socksServer.stopBind(oldBind)
		}
	}

	// Start all binds in the new set (reused listeners are skipped
	// inside startBind because their tcp/udp fields are already set).
	for i := range newBinds {
		if err := socksServer.startBind(&newBinds[i]); err != nil {
			socksServer.logger.Error(err.Error())
		}
	}

	socksServer.binds = newBinds

	// if logtarget used, we need to allow it to setup/update the ephemeral bind it uses
	if config.AppConfig.LogTarget != "" {
		resolved := make([]config.Bind, len(newBinds))
		for i := range newBinds {
			resolved[i] = newBinds[i].def
		}
		config.SetupLogTargetSink(resolved)
	}
}

// GetBinds returns the current bind definitions with resolved local ports
// (e.g. when "auto" was used, LocalPort is the OS-assigned ephemeral port).
func (socksServer *Server) GetBinds() []config.Bind {
	socksServer.bindsMu.RLock()
	out := make([]config.Bind, len(socksServer.binds))
	for i := range socksServer.binds {
		out[i] = socksServer.binds[i].def
	}
	socksServer.bindsMu.RUnlock()
	return out
}

func (socksServer *Server) stopBind(bind Bind) {
	if bind.udp != nil {
		bind.udp.Close()
		bind.udp = nil
	}
	if bind.tcp != nil {
		bind.tcp.Close()
		bind.tcp = nil
	}
}

func (socksServer *Server) startBind(bind *Bind) error {
	var err error
	// LocalPort 0 means "auto": let the OS choose an ephemeral port
	address := net.JoinHostPort(localhost, strconv.Itoa(bind.def.LocalPort))
	switch bind.def.Protocol {
	case config.UDPProtocol:
		if bind.udp != nil {
			return nil
		}
		bind.udp, err = net.ListenPacket("udp", address)
		if err != nil {
			return fmt.Errorf("StartBind() failed for: %+v because %v", bind.def, err)
		}
		if bind.def.LocalPort == 0 {
			if ua, ok := bind.udp.LocalAddr().(*net.UDPAddr); ok {
				bind.def.LocalPort = ua.Port
				socksServer.logger.Info("Bind auto -> local port %d (udp -> %s:%d)", bind.def.LocalPort, bind.def.To, bind.def.ToPort)
			}
		}

		packet := make([]byte, 2048)
		go func() {
			for {
				n, addr, err := bind.udp.ReadFrom(packet)
				if err != nil {
					socksServer.logger.Error("StartBind(udp): %v", err)
					continue
				}
				socksServer.forwardUDP(bind.udp, addr, bind.def.To, bind.def.ToPort, "rw", packet[:n])
			}
		}()

	case config.TLSProtocol:
		fallthrough
	case config.TCPProtocol:
		if bind.tcp != nil {
			return nil
		}
		bind.tcp, err = net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("StartBind() failed for: %+v because %v", bind.def, err)
		}
		if bind.def.LocalPort == 0 {
			if ta, ok := bind.tcp.Addr().(*net.TCPAddr); ok {
				bind.def.LocalPort = ta.Port
				socksServer.logger.Info("Bind auto -> local port %d (tcp/tls -> %s:%d)", bind.def.LocalPort, bind.def.To, bind.def.ToPort)
			}
		}

		go func() {
			for {
				conn, err := bind.tcp.Accept()
				if err != nil {
					if socksServer.Closed() {
						return
					}
					// Listener was intentionally closed (e.g. bind updated/removed).
					// Treat as a normal shutdown without logging an error.
					if errors.Is(err, net.ErrClosed) {
						return
					}
					// Check whether error is temporary
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						delayTime := 5 * time.Millisecond
						socksServer.logger.Warn("StartBind(): Accept error %v, retry in %v", err, delayTime)
						time.Sleep(delayTime)
						continue
					} else {
						socksServer.logger.Error(err.Error())
						bind.tcp.Close()
					}
					break
				}
				go socksServer.handleBind(conn, bind.def)
			}
		}()
	default:
		return fmt.Errorf("StartBind() Unknown protocol: %+v", bind.def)
	}
	return nil
}

func (socksServer *Server) handleBind(conn net.Conn, bind config.Bind) {
	connPort, err := socksServer.connectDevice(bind.To, bind.ToPort, bind.Protocol, "rw", func(*ConnectedPort) (net.Conn, error) {
		return conn, nil
	})

	if err != nil {
		socksServer.logger.Error("Failed to connectDevice(%v): %v", bind.To, err.Error())
	} else {
		connPort.Copy()
	}
}

// NewSocksServer generate socksserver struct
func NewSocksServer(socksCfg Config, clientManager *ClientManager) (*Server, error) {
	socksServer := &Server{
		logger:        config.AppConfig.Logger,
		clientManager: clientManager,
		datapool:      clientManager.GetPool(),
		resolver:      NewResolver(socksCfg, clientManager),
		closeCh:       make(chan struct{}),
		binds:         make([]Bind, 0),
	}
	if err := socksServer.SetConfig(socksCfg); err != nil {
		return nil, err
	}
	return socksServer, nil
}

// SetConfig update the config of socks server
func (socksServer *Server) SetConfig(config Config) error {
	if len(config.Fallback) > 0 && config.Fallback != "localhost" && config.Fallback != "false" {
		return fmt.Errorf("wrong parameters for socks fallback, valid values are 'localhost' or 'false'")
	}

	prevEnable := socksServer.Config.EnableSocks
	socksServer.Config = config

	if !prevEnable && config.EnableSocks {
		if err := socksServer.startSocksListeners(); err != nil {
			return err
		}
	} else if prevEnable && !config.EnableSocks {
		socksServer.stopSocksListeners()
	}

	return nil
}

// GetServer gets or creates a new SSL connection to the given server
func (socksServer *Server) GetServer(nodeID Address) (client *Client, err error) {
	return socksServer.clientManager.GetClientOrConnect(nodeID)
}

// Closed returns whether socks server had closed
func (socksServer *Server) Closed() bool {
	return isClosed(socksServer.closeCh)
}

// Close the socks server
func (socksServer *Server) Close() {
	socksServer.cd.Do(func() {
		close(socksServer.closeCh)
		socksServer.stopSocksListeners()
		socksServer.bindsMu.RLock()
		for _, bind := range socksServer.binds {
			if bind.tcp != nil {
				bind.tcp.Close()
			}
			if bind.udp != nil {
				bind.udp.Close()
			}
		}
		socksServer.bindsMu.RUnlock()
	})
}
