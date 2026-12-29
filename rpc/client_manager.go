// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1

package rpc

import (
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/edge"
	"github.com/diodechain/diode_client/util"
	"github.com/dominicletz/genserver"
	"golang.org/x/sync/singleflight"
)

// ClientManager struct for the client manager
type ClientManager struct {
	srv *genserver.GenServer

	targetClients int
	clients       []*Client
	// rebuildingBlockquick guards a global blockquick rebuild loop
	rebuildingBlockquick uint32
	clientMap            map[util.Address]*Client
	topClients           [2]*Client

	waitingAny  []*genserver.Reply
	waitingNode map[util.Address]*nodeRequest

	pool   *DataPool
	Config *config.Config

	// savedDefaultAddresses stores the default addresses that were removed when contract addresses were first detected
	savedDefaultAddresses config.StringValues

	portOpen2Mu             sync.RWMutex
	portOpen2Handlers       map[string]func(*edge.PortOpen2) error
	defaultPortOpen2Handler func(*edge.PortOpen2) error

	defaultClientsGroup *singleflight.Group

	hostConnectRetries map[string]*hostConnectRetry
	refillTimer        *time.Timer

	stopOnce sync.Once
	stopCh   chan struct{}

	rebuildMu              sync.Mutex
	lastRebuildReason      string
	lastRebuildCompletedAt time.Time
	rebuildAllowedAfter    time.Time
	rebuildCooldown        time.Duration
	rebuildNowFn           func() time.Time
	rebuildClientWindowFn  func(*Client, bool) error
}

const (
	hostConnectRetryMin = 5 * time.Second
	hostConnectRetryMax = 60 * time.Second
	// relaySessionMin is how long a connected relay must stay up before a drop
	// is treated as a normal disconnect. Shorter sessions get one immediate
	// retry, then the same host backoff as a failed dial.
	relaySessionMin = 30 * time.Second

	blockquickRebuildCooldownBase  = 15 * time.Second
	blockquickRebuildCooldownMax   = 5 * time.Minute
	blockquickRebuildCooldownReset = 10 * time.Minute
)

type hostConnectRetry struct {
	backoff    Backoff
	retryAfter time.Time
	// shortLived counts connects that died before relaySessionMin.
	shortLived int
}

type nodeRequest struct {
	host    string
	waiting []*genserver.Reply
	client  *Client
}

// NewClientManager returns a new manager rpc client
func NewClientManager(cfg *config.Config) *ClientManager {
	cm := &ClientManager{
		srv:                 genserver.New("ClientManager"),
		clientMap:           make(map[util.Address]*Client),
		waitingNode:         make(map[util.Address]*nodeRequest),
		pool:                NewPool(),
		Config:              cfg,
		targetClients:       5,
		portOpen2Handlers:   make(map[string]func(*edge.PortOpen2) error),
		defaultClientsGroup: &singleflight.Group{},
		hostConnectRetries:  make(map[string]*hostConnectRetry),
		stopCh:              make(chan struct{}),
	}
	if !config.AppConfig.LogDateTime {
		cm.srv.DeadlockCallback = nil
	}
	return cm
}

func (cm *ClientManager) Start() {
	cm.srv.Call(func() {
		for x := 0; x < cm.targetClients; x++ {
			cm.doAddClient()
		}
	})
	go cm.sortTopClients()
}

// SetPortOpen2Handler registers a portopen2 handler for a given port number.
// If port <= 0, the handler is treated as the default for any port.
func (cm *ClientManager) SetPortOpen2Handler(port int, handler func(*edge.PortOpen2) error) {
	key := ""
	if port > 0 {
		key = strconv.Itoa(port)
	}
	cm.portOpen2Mu.Lock()
	if key == "" {
		cm.defaultPortOpen2Handler = handler
	} else {
		cm.portOpen2Handlers[key] = handler
	}
	cm.portOpen2Mu.Unlock()
	cm.attachPortOpen2HandlerToClients()
}

func (cm *ClientManager) attachPortOpen2HandlerToClients() {
	cm.srv.Call(func() {
		for _, c := range cm.clients {
			cm.attachPortOpen2HandlerToClient(c)
		}
	})
}

func (cm *ClientManager) attachPortOpen2HandlerToClient(client *Client) {
	if client == nil {
		return
	}
	client.SetPortOpen2Handler(func(portOpen *edge.PortOpen2) error {
		hostPort, host := resolveRelayAddrFromClient(client)
		portOpen.RelayAddr = hostPort
		portOpen.RelayHost = host
		return cm.dispatchPortOpen2(portOpen)
	})
}

func (cm *ClientManager) dispatchPortOpen2(portOpen *edge.PortOpen2) error {
	if portOpen == nil {
		return fmt.Errorf("nil portopen2 request")
	}
	key := strings.TrimSpace(portOpen.PortName)
	var handler func(*edge.PortOpen2) error
	cm.portOpen2Mu.RLock()
	if key != "" {
		handler = cm.portOpen2Handlers[key]
		if handler == nil {
			if port, err := strconv.Atoi(key); err == nil {
				handler = cm.portOpen2Handlers[strconv.Itoa(port)]
			}
		}
	}
	if handler == nil {
		handler = cm.defaultPortOpen2Handler
	}
	cm.portOpen2Mu.RUnlock()
	if handler == nil {
		return fmt.Errorf("no portopen2 handler configured")
	}
	return handler(portOpen)
}

// GetClientByHost returns an existing client for host without connecting.
func (cm *ClientManager) GetClientByHost(host string) *Client {
	if host == "" {
		return nil
	}
	var found *Client
	cm.srv.Call(func() {
		norm := normalizeHostPort(host)
		for _, c := range cm.clients {
			if c == nil || c.Closing() {
				continue
			}
			if normalizeHostPort(c.host) == norm {
				found = c
				return
			}
		}
	})
	return found
}

// GetDefaultClients returns connected clients for configured RPC hosts.
// Concurrent callers are coalesced so only one connect loop runs at a time,
// avoiding thundering herd on ClientManager.connect() and timeout storms.
func (cm *ClientManager) GetDefaultClients() []*Client {
	v, _, _ := cm.defaultClientsGroup.Do("default", func() (interface{}, error) {
		return cm.getDefaultClientsUncached(), nil
	})
	return v.([]*Client)
}

// testHookGetDefaultClientsUncached, when non-nil, is called once at the start of getDefaultClientsUncached (for unit tests).
var testHookGetDefaultClientsUncached func()

// getDefaultClientsUncached does the actual GetClientOrConnect loop (used under singleflight).
func (cm *ClientManager) getDefaultClientsUncached() []*Client {
	if testHookGetDefaultClientsUncached != nil {
		testHookGetDefaultClientsUncached()
	}
	hosts := config.AppConfig.RemoteRPCAddrs
	clients := make([]*Client, 0, len(hosts))

	for _, host := range hosts {
		parsed, err := url.Parse(host)
		if err != nil {
			continue
		}
		if parsed.User.Username() == "" {
			continue
		}

		id, err := util.DecodeAddress(parsed.User.Username())
		if err != nil {
			continue
		}
		client, err := cm.GetClientOrConnect(id)
		if err != nil || client == nil {
			continue
		}
		clients = append(clients, client)
	}
	return clients
}

// ResolveRelayForDevice returns the relay node ID and address for a device by querying the network object.
func (cm *ClientManager) ResolveRelayForDevice(deviceID util.Address) (util.Address, string, string, error) {
	client := cm.GetNearestClient()
	if client == nil {
		return util.Address{}, "", "", fmt.Errorf("no connected relay")
	}
	device, err := client.GetObject(deviceID)
	if err != nil {
		return util.Address{}, "", "", err
	}
	var zero util.Address
	if device.ServerID == zero {
		return util.Address{}, "", "", fmt.Errorf("device server id missing")
	}
	node, err := client.GetNode(device.ServerID)
	if err != nil {
		return util.Address{}, "", "", err
	}
	host := strings.TrimSpace(string(node.Host))
	if host == "" {
		return util.Address{}, "", "", fmt.Errorf("relay host missing")
	}
	port := int(node.EdgePort)
	if port <= 0 {
		port = int(node.ServerPort)
	}
	if port <= 0 {
		return util.Address{}, "", "", fmt.Errorf("relay port missing")
	}
	return device.ServerID, net.JoinHostPort(host, strconv.Itoa(port)), host, nil
}

func normalizeHostPort(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		return net.JoinHostPort(strings.TrimSpace(strings.ToLower(h)), p)
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			if h, p := strings.TrimSpace(strings.ToLower(u.Hostname())), strings.TrimSpace(u.Port()); h != "" && p != "" {
				return net.JoinHostPort(h, p)
			}
		}
	}
	return host
}

func resolveRelayAddrFromClient(client *Client) (string, string) {
	if client == nil {
		return "", ""
	}
	if remoteAddr, err := client.RemoteAddr(); err == nil && remoteAddr != nil {
		if host, port, err := net.SplitHostPort(remoteAddr.String()); err == nil {
			return net.JoinHostPort(host, port), host
		}
		if strings.Contains(remoteAddr.String(), "://") {
			if u, err := url.Parse(remoteAddr.String()); err == nil {
				if host, port := strings.TrimSpace(u.Hostname()), strings.TrimSpace(u.Port()); host != "" && port != "" {
					return net.JoinHostPort(host, port), host
				}
			}
		}
		return remoteAddr.String(), remoteAddr.String()
	}
	if hostPort, err := client.Host(); err == nil {
		if host, port, err := net.SplitHostPort(hostPort); err == nil {
			return net.JoinHostPort(host, port), host
		}
		return hostPort, hostPort
	}
	return "", ""
}

// AddNewAddresses manages client connections based on contract-specified addresses.
// On first detection of contract addresses, saves current clients as defaults.
// When contract addresses are removed, restores the saved defaults.
func (cm *ClientManager) AddNewAddresses() {
	cm.srv.Call(func() {
		// Build set of contract addresses (valid, non-empty)
		contractAddresses := make(map[string]bool)
		for _, addr := range cm.Config.RemoteRPCAddrs {
			addr = strings.TrimSpace(addr)
			if addr != "" {
				contractAddresses[addr] = true
			}
		}

		// Build set of current client addresses
		clientAddresses := make(map[string]bool)
		for _, c := range cm.clients {
			clientAddresses[c.host] = true
		}

		hasContractAddresses := len(contractAddresses) > 0

		// Case 1: No contract addresses - restore defaults if we have contract clients
		if !hasContractAddresses {
			if len(cm.savedDefaultAddresses) == 0 {
				// No saved defaults, nothing to restore
				return
			}

			// Build set of saved default addresses
			savedDefaultsMap := make(map[string]bool)
			for _, addr := range cm.savedDefaultAddresses {
				savedDefaultsMap[addr] = true
			}

			// Find contract clients (not in saved defaults)
			var contractClients []*Client
			for _, c := range cm.clients {
				if !savedDefaultsMap[c.host] {
					contractClients = append(contractClients, c)
				}
			}

			if len(contractClients) == 0 {
				// Already using defaults
				return
			}

			// Restore defaults and close contract clients
			cm.Config.PrintInfo("All node addresses removed from perimeter, restoring cached default nodes")
			cm.Config.RemoteRPCAddrs = cm.savedDefaultAddresses
			cm.Config.Logger.Debug("Restoring %d cached default nodes: %v", len(cm.savedDefaultAddresses), cm.savedDefaultAddresses)

			cm.Config.PrintInfo(fmt.Sprintf("Closing %d nodes no longer in perimeter", len(contractClients)))
			for _, c := range contractClients {
				cm.Config.Logger.Debug("Closing contract node: %s", c.host)
				go c.Close()
			}
			return
		}

		// Case 2: Contract addresses present
		// Save current clients as defaults on first detection
		if len(cm.savedDefaultAddresses) == 0 {
			savedAddrs := make([]string, 0, len(cm.clients))
			for _, c := range cm.clients {
				savedAddrs = append(savedAddrs, c.host)
			}
			cm.savedDefaultAddresses = config.StringValues(savedAddrs)
			cm.Config.Logger.Debug("Cached %d default addresses for later restoration: %v", len(cm.savedDefaultAddresses), cm.savedDefaultAddresses)
		}

		// Find clients to close (not in contract addresses)
		var clientsToClose []*Client
		for _, c := range cm.clients {
			if !contractAddresses[c.host] {
				clientsToClose = append(clientsToClose, c)
			}
		}

		// Find unused contract addresses to add
		var unusedAddresses []string
		for addr := range contractAddresses {
			if !clientAddresses[addr] {
				unusedAddresses = append(unusedAddresses, addr)
			}
		}

		// Only act if there are changes needed
		if len(clientsToClose) == 0 && len(unusedAddresses) == 0 {
			return
		}

		// Close clients not in contract addresses
		if len(clientsToClose) > 0 {
			cm.Config.PrintInfo(fmt.Sprintf("Closing %d nodes no longer in perimeter", len(clientsToClose)))
			for _, c := range clientsToClose {
				cm.Config.Logger.Debug("Closing node: %s", c.host)
				go c.Close()
			}
		}

		// Add unused contract addresses up to targetClients
		if len(unusedAddresses) > 0 {
			currentCount := len(cm.clients)
			toAdd := cm.targetClients - currentCount
			if toAdd > 0 {
				if toAdd > len(unusedAddresses) {
					toAdd = len(unusedAddresses)
				}
				cm.Config.PrintInfo(fmt.Sprintf("Adding %d nodes from perimeter", toAdd))
				for i := 0; i < toAdd; i++ {
					addr := unusedAddresses[i]
					cm.Config.Logger.Debug("Adding new node: %s", addr)
					cm.startClient(addr)
				}
			}
		}
	})
}

func (cm *ClientManager) Stop() {
	cm.stopOnce.Do(func() {
		if cm.stopCh != nil {
			close(cm.stopCh)
		}
	})
	done := false
	cm.srv.Call2(func(r *genserver.Reply) bool {
		// When the Terminate function calls
		// this returns
		if done {
			return done
		}
		done = true

		if cm.srv.Terminate == nil {
			cm.srv.Terminate = func() { r.ReRun() }
		} else {
			old := cm.srv.Terminate
			cm.srv.Terminate = func() {
				r.ReRun()
				old()
			}
		}

		// When the last client is closed this will return
		cm.targetClients = 0
		if len(cm.clients) == 0 {
			cm.srv.Shutdown(0)
		}
		for _, c := range cm.clients {
			go c.Close()
		}
		return false
	})
}

func (cm *ClientManager) doAddClient() bool {
	host := cm.doSelectNextHost()
	if host == "" {
		return false
	}
	cm.startClient(host)
	return true
}

func (cm *ClientManager) hostConnectRetryReady(host string) bool {
	state := cm.hostConnectRetries[host]
	if state == nil {
		return true
	}
	return !time.Now().Before(state.retryAfter)
}

func (cm *ClientManager) recordHostConnectFailure(host string) {
	if host == "" {
		return
	}
	state, ok := cm.hostConnectRetries[host]
	if !ok {
		state = &hostConnectRetry{
			backoff: Backoff{
				Min:    hostConnectRetryMin,
				Max:    hostConnectRetryMax,
				Factor: 2,
				Jitter: true,
			},
		}
		cm.hostConnectRetries[host] = state
	}
	delay := state.backoff.Duration()
	state.retryAfter = time.Now().Add(delay)
	cm.Config.Logger.Debug("Relay connect backoff for %s: retry in %v", host, delay)
}

func (cm *ClientManager) clearHostConnectRetry(host string) {
	delete(cm.hostConnectRetries, host)
}

// noteHostConnected clears dial backoff for a host that reached the relay map.
// shortLived is left in place until the session proves stable.
func (cm *ClientManager) noteHostConnected(host string) {
	state := cm.hostConnectRetries[host]
	if state == nil {
		return
	}
	state.retryAfter = time.Time{}
}

// noteHostSessionEnded applies connect backoff after a host fails to stay up.
// A session shorter than relaySessionMin is allowed one immediate repeat.
func (cm *ClientManager) noteHostSessionEnded(host string, connected bool, connectedAt time.Time) {
	if host == "" {
		return
	}
	if !connected {
		cm.recordHostConnectFailure(host)
		return
	}
	if !connectedAt.IsZero() && time.Since(connectedAt) >= relaySessionMin {
		cm.clearHostConnectRetry(host)
		return
	}

	state, ok := cm.hostConnectRetries[host]
	if !ok {
		state = &hostConnectRetry{
			backoff: Backoff{
				Min:    hostConnectRetryMin,
				Max:    hostConnectRetryMax,
				Factor: 2,
				Jitter: true,
			},
		}
		cm.hostConnectRetries[host] = state
	}
	if state.shortLived >= 1 {
		cm.recordHostConnectFailure(host)
		return
	}
	state.shortLived++
	// Clear any stale retryAfter (e.g. from a concurrent dial failure for the same host)
	// so the first short-lived session still gets its one immediate retry.
	state.retryAfter = time.Time{}
}

func (cm *ClientManager) refillClients() {
	for len(cm.clients) < cm.targetClients {
		if !cm.doAddClient() {
			break
		}
	}
	cm.scheduleRefillIfNeeded()
}

func (cm *ClientManager) scheduleRefillIfNeeded() {
	if len(cm.clients) >= cm.targetClients || cm.targetClients == 0 {
		if cm.refillTimer != nil {
			cm.refillTimer.Stop()
			cm.refillTimer = nil
		}
		return
	}
	next := cm.nextHostRetryTime()
	if next.IsZero() {
		return
	}
	wait := time.Until(next)
	if wait < 0 {
		wait = 0
	}
	if cm.refillTimer != nil {
		cm.refillTimer.Stop()
	}
	cm.refillTimer = time.AfterFunc(wait, func() {
		cm.srv.Cast(func() {
			cm.refillTimer = nil
			cm.refillClients()
		})
	})
}

func (cm *ClientManager) nextHostRetryTime() time.Time {
	inUse := make(map[string]bool, len(cm.clients))
	for _, c := range cm.clients {
		inUse[c.host] = true
	}

	var next time.Time
	for host, state := range cm.hostConnectRetries {
		if inUse[host] || !state.retryAfter.After(time.Now()) {
			continue
		}
		if next.IsZero() || state.retryAfter.Before(next) {
			next = state.retryAfter
		}
	}
	return next
}

func (cm *ClientManager) startClient(host string) *Client {
	if host == "" {
		return nil
	}

	n := len(cm.clientMap)
	cm.Config.Logger.Debug("Adding relay#%d [] @ %s", n, host)
	client := NewClient(host, cm, cm.Config, cm.pool)
	cm.attachPortOpen2HandlerToClient(client)
	client.onConnect = func(nodeID util.Address) {
		if client.Closing() {
			return
		}
		cm.Config.Logger.Debug("Added relay#%d [%s] @ %s", n, nodeID.HexString(), host)
		cm.srv.Cast(func() {
			if client.Closing() {
				return
			}
			client.connectedAt = time.Now()
			cm.noteHostConnected(host)
			cm.clientMap[nodeID] = client
			for _, c := range cm.waitingAny {
				c.ReRun()
			}
			cm.waitingAny = []*genserver.Reply{}
			if req := cm.waitingNode[nodeID]; req != nil {
				for _, c := range req.waiting {
					c.ReRun()
				}
			}
			delete(cm.waitingNode, nodeID)
		})
	}
	client.srv.Terminate = func() {
		cm.detachClient(client)
	}
	client.Start()
	cm.clients = append(cm.clients, client)
	return client
}

func (cm *ClientManager) detachClient(client *Client) {
	if client == nil {
		return
	}
	cm.srv.Cast(func() {
		wasTracked := false
		wasConnected := false
		for key, c := range cm.clientMap {
			if c == client {
				wasTracked = true
				wasConnected = true
				delete(cm.clientMap, key)
				break
			}
		}
		for idx, c := range cm.clients {
			if c == client {
				wasTracked = true
				cm.clients = append(cm.clients[:idx], cm.clients[idx+1:]...)
				break
			}
		}
		for key, req := range cm.waitingNode {
			if req.client == client {
				wasTracked = true
				for _, w := range req.waiting {
					w.ReRun()
				}
				delete(cm.waitingNode, key)
				break
			}
		}

		if !wasTracked {
			return
		}

		cm.noteHostSessionEnded(client.host, wasConnected, client.connectedAt)
		cm.refillClients()

		if cm.targetClients == 0 {
			cm.srv.Shutdown(0)
		} else {
			cm.doSortTopClients()
		}
	})
}

func (cm *ClientManager) GetPool() (datapool *DataPool) {
	return cm.pool
}

func (cm *ClientManager) GetClient(nodeID util.Address) (client *Client) {
	cm.srv.Call(func() {
		if c := cm.clientMap[nodeID]; c != nil && !c.Closing() {
			client = c
		}
	})
	return client
}

// StartConnectBackground begins connecting to nodeID without blocking the caller.
// Duplicate calls are harmless; connect deduplicates in-flight dials per node.
func (cm *ClientManager) StartConnectBackground(nodeID util.Address) {
	if nodeID == (util.Address{}) {
		return
	}
	if cm.GetClient(nodeID) != nil {
		return
	}
	go func() {
		_, _ = cm.GetClientOrConnect(nodeID)
	}()
}

func (cm *ClientManager) GetClientOrConnect(nodeID util.Address) (client *Client, err error) {
	if client = cm.GetClient(nodeID); client != nil {
		return
	}

	// Need to find the destination host, so ask another node for it
	fclient := cm.GetNearestClient()
	if fclient == nil {
		return nil, fmt.Errorf("couldn't find nearest server in pool %s", nodeID.HexString())
	}
	serverObj, err := fclient.GetNode(nodeID)
	if err != nil {
		fclient.Log().Error("GetServer(): failed to getnode %v", err)
		return
	}

	if util.PubkeyToAddress(serverObj.ServerPubKey) != nodeID {
		err = fmt.Errorf("GetServer(): wrong signature in server object %+v", serverObj)
		return
	}

	// TODO: Remove once server logic is fixed
	if serverObj.EdgePort == 41045 {
		serverObj.EdgePort = 41046
	}

	// Prefer the configured diodeaddrs entry (DNS name) when this node ID is
	// already known, so logs/backoff keys stay consistent with config-seeded
	// clients instead of the network-object IP from GetNode.
	host := cm.configuredRPCAddrForNode(nodeID)
	if host == "" {
		host = net.JoinHostPort(string(serverObj.Host), fmt.Sprintf("%d", serverObj.EdgePort))
	}
	client, err = cm.connect(nodeID, host)
	if err != nil {
		err = fmt.Errorf("couldn't connect to server: '%s' with error '%v'", host, err)
	}
	return
}

// configuredRPCAddrForNode returns the exact RemoteRPCAddrs entry for nodeID
// when present (e.g. diode://0x…@eu1.prenet.diode.io:41046). Empty if unknown.
func (cm *ClientManager) configuredRPCAddrForNode(nodeID util.Address) string {
	if cm == nil || cm.Config == nil || nodeID == (util.Address{}) {
		return ""
	}
	for _, addr := range cm.Config.RemoteRPCAddrs {
		parsed, err := url.Parse(addr)
		if err != nil || parsed.User == nil || parsed.User.Username() == "" {
			continue
		}
		id, err := util.DecodeAddress(parsed.User.Username())
		if err != nil {
			continue
		}
		if id == nodeID {
			return addr
		}
	}
	return ""
}

func (cm *ClientManager) connect(nodeID util.Address, host string) (ret *Client, err error) {
	if host == "" {
		return nil, fmt.Errorf("connect() error: Host is nil")
	}

	var connectClient *Client
	var connectErr error
	callErr := cm.srv.Call2Timeout(func(r *genserver.Reply) bool {
		if client, ok := cm.clientMap[nodeID]; ok && client != nil && !client.Closing() {
			connectClient = client
			return true
		}

		req := cm.waitingNode[nodeID]
		if req != nil {
			for _, w := range req.waiting {
				if w == r {
					connectErr = fmt.Errorf("connection failed")
					return true
				}
			}
		}

		if req == nil || req.client == nil || req.client.Closing() {
			targetHost := host
			if req != nil && req.host != "" {
				targetHost = req.host
			}
			if !cm.hostConnectRetryReady(targetHost) {
				connectErr = fmt.Errorf("relay %s is in connect backoff", targetHost)
				return true
			}
			if req == nil {
				req = &nodeRequest{host: targetHost}
				cm.waitingNode[nodeID] = req
			}
			req.client = cm.startClient(req.host)
		}

		req.waiting = append(req.waiting, r)

		go func() {
			// Cleanup if the client is not found after 20 seconds
			time.Sleep(20 * time.Second)
			cm.srv.Cast(func() {
				req := cm.waitingNode[nodeID]
				if req == nil {
					return
				}
				for i, w := range req.waiting {
					if w == r {
						req.waiting = append(req.waiting[:i], req.waiting[i+1:]...)
						break
					}
				}
				if len(req.waiting) == 0 {
					delete(cm.waitingNode, nodeID)
				}
			})
		}()

		return false
	}, 15*time.Second)

	if callErr != nil {
		err = callErr
	} else {
		ret = connectClient
		err = connectErr
	}

	if err != nil {
		waiters := -1
		cm.srv.Call(func() {
			if req := cm.waitingNode[nodeID]; req != nil {
				waiters = len(req.waiting)
			}
		})
		cm.warnHostFailureOnce(host, "manager-connect", "ClientManager.connect: timeout or failure nodeID=%s host=%s waiter_depth=%d", nodeID.HexString(), host, waiters)
	}

	return
}

func (cm *ClientManager) warnHostFailureOnce(host, kind, format string, args ...interface{}) {
	warnHostFailureOnce(host, kind, format, cm.Config.Logger, args...)
}

func (cm *ClientManager) resetBlockquickState(reason string) {
	cm.srv.Call(func() {
		cm.doResetBlockquickState(reason)
	})
}

func orderRebuildClients(clients []*Client, trigger *Client) []*Client {
	ordered := make([]*Client, 0, len(clients))
	var triggered *Client
	for _, client := range clients {
		if trigger != nil && client == trigger {
			triggered = client
			continue
		}
		ordered = append(ordered, client)
	}
	if triggered != nil {
		ordered = append(ordered, triggered)
	}
	return ordered
}

func (cm *ClientManager) isStopped() bool {
	if cm.stopCh == nil {
		return false
	}
	select {
	case <-cm.stopCh:
		return true
	default:
		return false
	}
}

func (cm *ClientManager) allowBlockquickRebuild(reason string, now time.Time) bool {
	cm.rebuildMu.Lock()
	defer cm.rebuildMu.Unlock()

	if reason != "" && reason == cm.lastRebuildReason && now.Before(cm.rebuildAllowedAfter) {
		return false
	}
	return true
}

func (cm *ClientManager) recordBlockquickRebuildDone(reason string, completedAt time.Time) time.Duration {
	cm.rebuildMu.Lock()
	defer cm.rebuildMu.Unlock()

	if reason != "" && reason == cm.lastRebuildReason && completedAt.Sub(cm.lastRebuildCompletedAt) < blockquickRebuildCooldownReset {
		if cm.rebuildCooldown == 0 {
			cm.rebuildCooldown = blockquickRebuildCooldownBase
		} else {
			cm.rebuildCooldown *= 2
			if cm.rebuildCooldown > blockquickRebuildCooldownMax {
				cm.rebuildCooldown = blockquickRebuildCooldownMax
			}
		}
	} else {
		cm.rebuildCooldown = 0
	}
	cm.lastRebuildReason = reason
	cm.lastRebuildCompletedAt = completedAt
	cm.rebuildAllowedAfter = completedAt.Add(cm.rebuildCooldown)
	return cm.rebuildCooldown
}

func (cm *ClientManager) startGlobalBlockquickRebuild(trigger *Client, reason string) {
	if reason == "" {
		reason = "blockquick window reset"
	}
	if cm.isStopped() {
		return
	}
	nowFn := cm.rebuildNowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	if !cm.allowBlockquickRebuild(reason, nowFn()) {
		cm.Config.Logger.Debug("Global blockquick rebuild skipped due to cooldown (%s)", reason)
		return
	}
	if !atomic.CompareAndSwapUint32(&cm.rebuildingBlockquick, 0, 1) {
		cm.Config.Logger.Debug("Global blockquick rebuild already running (%s)", reason)
		return
	}

	go func() {
		defer atomic.StoreUint32(&cm.rebuildingBlockquick, 0)

		rebuildFn := cm.rebuildClientWindowFn
		if rebuildFn == nil {
			rebuildFn = (*Client).rebuildBlockquickWindow
		}

		backoff := 5 * time.Second
		for {
			if cm.isStopped() {
				return
			}
			cm.resetBlockquickState(reason)

			clients := orderRebuildClients(cm.ClientsByLatency(), trigger)
			if len(clients) == 0 {
				cm.Config.Logger.Warn("Global blockquick rebuild: no clients available (%s)", reason)
			}

			var primaryClient *Client
			for _, client := range clients {
				if cm.isStopped() {
					return
				}
				allowReset := primaryClient == nil
				if err := rebuildFn(client, allowReset); err != nil {
					client.Log().Error("Global blockquick rebuild failed (%s): %v", reason, err)
					if primaryClient != nil {
						go client.Close()
					}
					continue
				}

				if primaryClient == nil {
					primaryClient = client
				}
			}

			if primaryClient != nil {
				cooldown := cm.recordBlockquickRebuildDone(reason, nowFn())
				if cooldown > 0 {
					primaryClient.Log().Info("Global blockquick rebuild succeeded (%s); next identical trigger cooled down for %s", reason, cooldown)
				} else {
					primaryClient.Log().Info("Global blockquick rebuild succeeded (%s)", reason)
				}
				return
			}

			timer := time.NewTimer(backoff)
			select {
			case <-cm.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}()
}

func (cm *ClientManager) doResetBlockquickState(reason string) {

	if err := resetLastValid(); err != nil {
		cm.Config.Logger.Error("Blockquick downgrade failed to reset stored window: %v", err)
		return
	}

	if reason == "" {
		cm.Config.Logger.Warn("Reset blockquick window")
	} else {
		cm.Config.Logger.Warn("Reset blockquick window (%s)", reason)
	}

	for _, client := range cm.clients {
		if err := client.clearBlockquickWindow(); err != nil {
			client.Log().Error("Blockquick downgrade failed to clear memory window: %v", err)
		}
	}
}

func (cm *ClientManager) GetNearestClient() (client *Client) {
	cm.srv.Call2(func(r *genserver.Reply) bool {
		if len(cm.clientMap) == 0 {
			cm.waitingAny = append(cm.waitingAny, r)
			return false
		}

		client = cm.topClient(0)
		// If for some reason topclient returned nil (which it could do because it checks for closed
		// clients), we should wait for a new client to be added.  This is a blocking behavior
		// but it is much preferable to the behavior of returning a closed/closing client
		// and every caller then has to go through a timeout process to get a new client.
		if client == nil {
			cm.waitingAny = append(cm.waitingAny, r)
			return false
		}
		return true
	})
	return
}

// CallWithClientFailover runs fn with each connected client in latency order until fn
// returns nil or a non-transient error. On transient errors (dropped connection, dead
// genserver, cancelled RPC, timeouts, etc.) it tries the next relay.
//
// Prefer this over GetNearestClient for one-off CLI paths where a single bad relay
// should not doom the command. For long-lived sessions that must stick to one node,
// use GetNearestClient or GetClient as appropriate.
func (cm *ClientManager) CallWithClientFailover(op string, fn func(*Client) error) error {
	clients := cm.ClientsByLatency()
	if len(clients) == 0 {
		return fmt.Errorf("no rpc clients available")
	}
	var lastErr error
	for i, c := range clients {
		err := fn(c)
		if err == nil {
			return nil
		}
		lastErr = err
		if !IsTransientRPCError(err) {
			return err
		}
		if i+1 < len(clients) {
			host, herr := c.Host()
			if herr != nil {
				host = "unknown"
			}
			cm.Config.Logger.Info("%s: transient RPC error on %q, trying next relay (%d/%d): %v", op, host, i+1, len(clients), err)
		}
	}
	return lastErr
}

// PeekNearestAddresses is a non-blocking version of GetNearestClient but can return nil
func (cm *ClientManager) PeekNearestAddresses() (prim *util.Address, secd *util.Address) {
	primClient, secdClient := cm.PeekNearestClients()

	if primClient != nil {
		prim = &primClient.serverID
	}

	if secdClient != nil {
		secd = &secdClient.serverID
	}
	return
}

func (cm *ClientManager) PeekNearestClients() (prim *Client, secd *Client) {
	cm.srv.Call(func() {
		if primary := cm.topClient(0); primary != nil {
			prim = primary
		}
		if secondary := cm.topClient(1); secondary != nil {
			secd = secondary
		}
	})
	return
}

func (cm *ClientManager) ClientsByLatency() (clients []*Client) {
	cm.srv.Call(func() {
		clients = make([]*Client, 0, len(cm.clientMap))
		for _, client := range cm.clientMap {
			if client == nil || client.Closing() {
				continue
			}
			clients = append(clients, client)
		}
	})
	sort.Sort(ByLatency(clients))
	return
}

type ByLatency []*Client

func (a ByLatency) Len() int           { return len(a) }
func (a ByLatency) Swap(i, j int)      { a[i], a[j] = a[j], a[i] }
func (a ByLatency) Less(i, j int) bool { return a[i].averageLatency() < a[j].averageLatency() }

func (cm *ClientManager) topClient(n int) *Client {
	if n >= len(cm.topClients) {
		return nil
	}
	// If the top client is nil or if it is closed/closing, we need to refresh the top clients.
	needRefresh := (cm.topClients[n] == nil && len(cm.clientMap) >= n) ||
		(cm.topClients[n] != nil && cm.topClients[n].Closing())
	if needRefresh {
		cm.doSortTopClients()
	}
	return cm.topClients[n]
}

func (cm *ClientManager) sortTopClients() {
	cm.srv.Cast(func() {
		cm.doSortTopClients()
		time.AfterFunc(time.Minute, func() { cm.sortTopClients() })
	})
}

func (cm *ClientManager) doSortTopClients() {
	onlineClients := make(ByLatency, 0, len(cm.clientMap))
	for _, client := range cm.clientMap {
		if client.Closing() {
			continue
		}
		onlineClients = append(onlineClients, client)
	}

	var before [2]*Client
	copy(before[:], cm.topClients[:])

	sort.Sort(onlineClients)
	if len(onlineClients) > 0 {
		cm.topClients[0] = onlineClients[0]
		if len(onlineClients) > 1 {
			cm.topClients[1] = onlineClients[1]
		} else {
			cm.topClients[1] = nil
		}
	} else {
		cm.topClients[0] = nil
	}
}

func (cm *ClientManager) doSelectNextHost() string {
	hosts := make(map[string]bool, len(cm.clients))
	for _, c := range cm.clients {
		hosts[c.host] = true
	}

	var candidates []string
	for _, c := range cm.Config.RemoteRPCAddrs {
		if _, ok := hosts[c]; ok {
			continue
		}
		if !cm.hostConnectRetryReady(c) {
			continue
		}
		candidates = append(candidates, c)
	}

	if len(candidates) > 0 {
		return candidates[rand.Intn(len(candidates))]
	}
	return ""
}
