// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1

// Package rpc ConnectedPort has been turned into an actor
// https://www.gophercon.co.uk/videos/2016/an-actor-model-in-go/
// Ensure all accesses are wrapped in port.cmdChan <- func() { ... }

package rpc

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diodechain/diode_client/blockquick"
	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/contract"
	"github.com/diodechain/diode_client/edge"
	"github.com/diodechain/diode_client/util"
	"github.com/diodechain/openssl"
	"github.com/diodechain/zap"
	"github.com/dominicletz/genserver"
	gethCrypto "github.com/ethereum/go-ethereum/crypto"
)

const (
	// 4194304 = 1024 * 4096 (server limit is 41943040)
	packetLimit                  = 65000
	ticketBound                  = 4194304
	callQueueSize                = 1024
	blockquickDowngradeThreshold = 5
	blockquickValidationError    = "couldn't validate any new blocks"
)

var (
	globalRequestID            uint64 = 0
	errEmptyBNSresult                 = fmt.Errorf("couldn't resolve name (null)")
	errSendTransactionFailed          = fmt.Errorf("server returned false")
	errClientClosed                   = fmt.Errorf("rpc client was closed")
	errPortOpenTimeout                = fmt.Errorf("portopen timeout")
	startupBlockMismatchWarned uint32
	hostFailureWarned          sync.Map
)

// Client struct for rpc client
type Client struct {
	host                 string
	backoff              Backoff
	s                    *SSL
	enableMetrics        bool
	metrics              *Metrics
	Verbose              bool
	clientMan            *ClientManager
	cm                   *callManager
	localTimeout         time.Duration
	pool                 *DataPool
	config               *config.Config
	bq                   *blockquick.Window
	lastTicket           *edge.DeviceTicket
	ticketHeadMu         sync.Mutex
	baseHead             edge.BlockReference
	baseHeadAt           time.Time
	latencySum           int64
	latencyCount         int64
	serverID             util.Address
	onConnect            func(util.Address)
	bqFailures           int
	rebuildingBlockquick uint32
	// close event
	OnClose func()

	closed  atomic.Bool // set true when fully closed (atomic: read from any goroutine e.g. Start/recv loops)
	closing uint32      // set before Close() callback runs; allows GetNearestClient to exclude client earlier
	srv     *genserver.GenServer
	timer   *Timer

	portOpen2Handler atomic.Value

	// connectedAt is owned by ClientManager.srv and set when the relay enters clientMap.
	connectedAt time.Time

	callContextHook func(method string, args ...interface{}) (interface{}, error)
}

func getRequestID() uint64 {
	return atomic.AddUint64(&globalRequestID, 1)
}

// NewClient returns rpc client
func NewClient(host string, clientMan *ClientManager, cfg *config.Config, pool *DataPool) *Client {
	client := &Client{
		latencySum:   100_000,
		latencyCount: 1,
		host:         host,
		srv:          genserver.New("Client"),
		clientMan:    clientMan,
		cm:           NewCallManager(callQueueSize),
		localTimeout: 15 * time.Second,
		pool:         pool,
		backoff: Backoff{
			Min:    5 * time.Second,
			Max:    10 * time.Second,
			Factor: 2,
			Jitter: true,
		},
		config:        cfg,
		enableMetrics: cfg.EnableMetrics,
		timer:         NewTimer(),
	}
	var handler func(*edge.PortOpen2) error
	client.portOpen2Handler.Store(handler)

	if client.enableMetrics {
		client.metrics = NewMetrics()
	}

	if !config.AppConfig.LogDateTime {
		client.srv.DeadlockCallback = nil
	}

	return client
}

func (client *Client) averageLatency() int64 {
	return client.latencySum / client.latencyCount
}

func (client *Client) addLatencyMeasurement(latency time.Duration) {
	client.latencySum += latency.Milliseconds()
	client.latencyCount++
}

// testHookBeforeDialContext, when non-nil, runs in dialNewSession after GetContext and before
// DialContext (used by tests to simulate a slow connect without depending on TLS timing).
var testHookBeforeDialContext func()

// dialNewSession performs TCP/TLS dial off the Client GenServer loop so insertCall and other
// actor work are not starved during slow connects (see gateway lockup investigation).
func (client *Client) dialNewSession() (s *SSL, dialDuration time.Duration, err error) {
	host := normalizeHostPort(client.host)
	t0 := time.Now()
	ctxAt := time.Now()
	ctx := client.pool.GetContext()
	getCtxLatency := time.Since(ctxAt)
	dialAt := time.Now()
	if testHookBeforeDialContext != nil {
		testHookBeforeDialContext()
	}
	s, err = DialContext(ctx, host, openssl.InsecureSkipHostVerification)
	dialDuration = time.Since(dialAt)
	total := time.Since(t0)
	if err != nil {
		client.Log().Debug("Client dial failed: host=%s get_context=%v dial=%v total=%v err=%v", host, getCtxLatency, dialDuration, total, err)
		return nil, 0, err
	}
	if total > 500*time.Millisecond {
		client.Log().Debug("Client dial slow: host=%s get_context=%v dial=%v total=%v", host, getCtxLatency, dialDuration, total)
	}
	return s, dialDuration, nil
}

func (client *Client) connectWithRetries() (s *SSL, lastDialDuration time.Duration, err error) {
	s, lastDialDuration, err = client.dialNewSession()
	if err == nil {
		return s, lastDialDuration, nil
	}
	if isFastFailDialError(err) {
		return nil, 0, fmt.Errorf("failed to connect to host %s: %w", client.host, err)
	}
	for i := 1; i <= client.config.RetryTimes; i++ {
		dur := client.backoff.Duration()
		client.Log().Info("Retry to connect (%d/%d), waiting %s", i, client.config.RetryTimes, dur.String())
		time.Sleep(dur)
		s, lastDialDuration, err = client.dialNewSession()
		if err == nil {
			return s, lastDialDuration, nil
		}
	}
	return nil, 0, fmt.Errorf("failed to connect to host: %s", client.host)
}

func (client *Client) installConnection(s *SSL, lastDialDuration time.Duration) (err error) {
	defer func() {
		if err != nil && s != nil {
			s.Close()
		}
	}()
	var installErr error
	callErr := client.srv.Call(func() {
		if client.closed.Load() {
			installErr = fmt.Errorf("client closed during connect")
			return
		}
		client.s = s
		client.addLatencyMeasurement(lastDialDuration)
		go client.recvMessageLoop()
		client.cm.SendCallPtr = client.sendCall
	})
	if callErr != nil {
		err = callErr
		return err
	}
	err = installErr
	return err
}

// Info logs to logger in Info level
func (client *Client) Log() *config.Logger {
	return client.config.Logger.With(zap.String("server", normalizeHostPort(client.host)))
}

// SetPortOpen2Handler configures a handler for inbound portopen2 requests.
func (client *Client) SetPortOpen2Handler(handler func(*edge.PortOpen2) error) {
	client.portOpen2Handler.Store(handler)
}

// Host returns the non-resolved addr name of the host
func (client *Client) Host() (host string, err error) {
	err = client.callTimeout(func() {
		if client.s != nil {
			host = client.s.addr
		}
	})
	return
}

// RemoteAddr returns the remote network address of the RPC connection.
func (client *Client) RemoteAddr() (addr net.Addr, err error) {
	err = client.callTimeout(func() {
		if client.s != nil {
			addr = client.s.RemoteAddr()
		}
	})
	return
}

// GetDeviceKey returns device key of given ref
func (client *Client) GetDeviceKey(ref string) string {
	if client == nil {
		return ""
	}

	prefix := util.EncodeToString(client.serverID[:])
	return fmt.Sprintf("%s:%s", prefix, ref)
}

func (client *Client) waitResponse(call *Call) (res interface{}, err error) {
	defer call.Clean(CLOSED)
	defer client.srv.Cast(func() { client.cm.RemoveCallByID(call.id) })
	resp, ok := <-call.response
	if !ok {
		host, _ := client.Host()
		err = CancelledError{host}
		if call.sender != nil {
			call.sender.remoteErr = io.EOF
			call.sender.Close()
		}
		return
	}
	if rpcError, ok := resp.(edge.Error); ok {
		err = RPCError{rpcError}
		if call.sender != nil {
			call.sender.remoteErr = RPCError{rpcError}
			call.sender.Close()
		}
		return
	}
	res = resp
	return res, nil
}

// RespondContext sends a message (a response) without expecting a response
func (client *Client) RespondContext(requestID uint64, responseType string, method string, args ...interface{}) (call *Call, err error) {
	buf := &bytes.Buffer{}
	_, err = edge.NewResponseMessage(buf, requestID, responseType, method, args...)
	if err != nil {
		return
	}
	call = &Call{
		sender: nil,
		id:     requestID,
		method: method,
		data:   buf,
	}
	err = client.insertCall(call)
	return
}

func (client *Client) callTimeout(fun func()) error {
	// Long enough timeout to at least survive initial reconnect attempts
	if client == nil {
		return fmt.Errorf("Client disconnected")
	}
	return client.srv.CallTimeout(fun, 30*time.Second)
}

// CastContext returns a response future after calling the rpc
func (client *Client) CastContext(sender *ConnectedPort, method string, args ...interface{}) (call *Call, err error) {
	var parseCallback func([]byte) (interface{}, error)
	buf := &bytes.Buffer{}
	reqID := getRequestID()
	parseCallback, err = edge.NewMessage(buf, reqID, method, args...)
	if err != nil {
		return
	}
	call = &Call{
		sender:   sender,
		id:       reqID,
		method:   method,
		data:     buf,
		Parse:    parseCallback,
		response: make(chan interface{}, 1),
	}
	err = client.insertCall(call)
	return
}

func (client *Client) insertCall(call *Call) (err error) {
	timeout := client.callTimeout(func() {
		if client.closed.Load() {
			err = errClientClosed
			return
		}
		err = client.cm.Insert(call)
	})
	if err == nil {
		err = timeout
	}
	return
}

// CallContext returns the response after calling the rpc
func (client *Client) CallContext(method string, args ...interface{}) (res interface{}, err error) {
	if client.callContextHook != nil {
		return client.callContextHook(method, args...)
	}
	var resCall *Call
	var ts time.Time
	var tsDiff time.Duration
	resCall, err = client.CastContext(nil, method, args...)
	if err != nil {
		return
	}
	ts = time.Now()
	res, err = client.waitResponse(resCall)
	if err != nil {
		switch err.(type) {
		case CancelledError:
			// client.Log().Warn("Call %s has been cancelled, drop the call", method)
			return
		}
	}
	tsDiff = time.Since(ts)
	if client.enableMetrics {
		client.metrics.UpdateRPCTimer(tsDiff)
	}
	return
}

func (client *Client) isRecentTicket(tck *edge.DeviceTicket) bool {
	if tck == nil {
		return false
	}
	var chainID uint64
	switch tck.Version {
	case 1:
		chainID = config.DiodeChainID
	case 2:
		// Retired Moonbeam id 1284 is still valid here; ticketChainHead returns its frozen head.
		chainID = tck.ChainID
	default:
		return false
	}
	head, err := client.ticketChainHead(chainID)
	if err != nil {
		return false
	}
	return tck.IsRecentAtPeak(head.Number, head.Timestamp)
}

// ValidateNetwork validate blockchain network is secure and valid
// Run blockquick algorithm, more information see: https://eprint.iacr.org/2019/579.pdf
func (client *Client) validateNetwork() error {
	return client.validateNetworkWithOptions(true)
}

func (client *Client) validateNetworkWithOptions(allowResetStored bool) error {

	lvbn, lvbh := restoreLastValid()
	blockNumMin := lvbn - windowSize + 1

	// Fetching at least window size blocks -- this should be cached on disk instead.
	blockHeaders, err := client.GetBlockHeadersUnsafe(blockNumMin, lvbn)
	if err != nil {
		client.Log().Error("Cannot fetch blocks %v-%v error: %v", blockNumMin, lvbn, err)
		return err
	}
	if len(blockHeaders) != windowSize {
		client.Log().Error("ValidateNetwork(): len(blockHeaders) != windowSize (%v, %v)", len(blockHeaders), windowSize)
		return fmt.Errorf("validateNetwork(): len(blockHeaders) != windowSize (%v, %v)", len(blockHeaders), windowSize)
	}

	// Checking last valid header
	hash := blockHeaders[windowSize-1].Hash()
	if hash != lvbh {
		if allowResetStored {
			// the lvbh was different, remove the lvbn
			client.Log().Debug("Reference block does not match -- resetting stored blockquick window.")
			if err := resetLastValid(); err != nil {
				client.Log().Warn("Failed to reset last valid block: %v", err)
			}
		} else {
			client.Log().Debug("Reference block does not match during trailing rebuild -- leaving stored blockquick window intact.")
		}
		return fmt.Errorf("sent reference block does not match %v: %v != %v", lvbn, lvbh, hash)
	}

	// Checking chain of previous blocks
	for i := windowSize - 2; i >= 0; i-- {
		if blockHeaders[i].Hash() != blockHeaders[i+1].Parent() {
			number := blockHeaders[i].Number()
			hash := blockHeaders[i].Hash().String()
			nextParent := blockHeaders[i+1].Parent().String()
			return fmt.Errorf("block header chain mismatch at height %d: hash %s != next parent %s", number, hash, nextParent)
		}
		if !blockHeaders[i].ValidateSig() {
			return fmt.Errorf("received blocks signature is not valid: %v", blockHeaders[i])
		}
	}

	// Starting to fetch new blocks
	peak, err := client.GetBlockPeak()
	if err != nil {
		return err
	}
	blockNumMax := peak - confirmationSize + 1
	// fetch more blocks than windowSize
	blocks, err := client.GetBlockquick(uint64(lvbn), uint64(windowSize+confirmationSize+1))
	if err != nil {
		return err
	}

	win, err := blockquick.New(blockHeaders, windowSize)
	if err != nil {
		return err
	}

	if len(blocks) == 0 {
		client.Log().Debug("received blockrange: empty")
	} else {
		first := blocks[0].Number()
		last := blocks[len(blocks)-1].Number()
		client.Log().Debug("received blockrange: %d-%d (%d)", first, last, len(blocks))
	}

	candidates := blocks
	for i, block := range blocks {
		// due to blocks order by block number, break loop here
		if block.Number() > blockNumMax {
			candidates = blocks[:i]
			break
		}
	}
	if err := validateAdjacentBlockHeaders(blockHeaders[windowSize-1], candidates); err != nil {
		logBlockrangeDetail(client, blocks)
		return err
	}

	for _, block := range candidates {
		if err := win.AddBlock(block, true); err != nil {
			logBlockrangeDetail(client, blocks)
			return err
		}
	}

	newlvbn, _ := win.Last()
	if newlvbn == lvbn {
		if peak-windowSize > lvbn {
			logBlockrangeDetail(client, blocks)
			return fmt.Errorf("couldn't validate any new blocks %v < %v", lvbn, peak)
		}
	}

	if err = client.callTimeout(func() { client.bq = win }); err != nil {
		return err
	}
	if allowResetStored {
		client.storeLastValid()
	}
	return nil
}

func validateAdjacentBlockHeaders(anchor blockquick.BlockHeader, blocks []blockquick.BlockHeader) error {
	anchorNum := anchor.Number()
	anchorHash := anchor.Hash()
	for i, curr := range blocks {
		switch curr.Number() {
		case anchorNum:
			if curr.Hash() != anchorHash {
				return fmt.Errorf("block header chain mismatch at height %d: hash %s != anchor %s", anchorNum, anchorHash.String(), curr.Hash().String())
			}
		case anchorNum + 1:
			if curr.Parent() != anchorHash {
				return fmt.Errorf("block header chain mismatch at height %d: hash %s != next parent %s", anchorNum, anchorHash.String(), curr.Parent().String())
			}
		}
		if i == 0 {
			continue
		}
		prev := blocks[i-1]
		if curr.Number() == prev.Number() && curr.Hash() != prev.Hash() {
			return fmt.Errorf("block header chain mismatch at height %d: duplicate height hash %s != %s", prev.Number(), prev.Hash().String(), curr.Hash().String())
		}
		if curr.Number() == prev.Number()+1 && curr.Parent() != prev.Hash() {
			return fmt.Errorf("block header chain mismatch at height %d: hash %s != next parent %s", prev.Number(), prev.Hash().String(), curr.Parent().String())
		}
	}
	return nil
}

func logBlockrangeDetail(client *Client, blocks []blockquick.BlockHeader) {
	if client.config == nil || (!client.config.Debug && !client.config.LogDateTime) {
		return
	}
	if len(blocks) == 0 {
		client.Log().Debug("received blockrange detail: empty")
		return
	}
	numbers := make([]uint64, len(blocks))
	for i, block := range blocks {
		numbers[i] = block.Number()
	}
	client.Log().Debug("received blockrange detail: %v", numbers)
}

/**
 * Server RPC
 */

// GetBlockPeak returns block peak
func (client *Client) GetBlockPeak() (uint64, error) {
	rawBlockPeak, err := client.CallContext("getblockpeak")
	if err != nil {
		return 0, err
	}
	if blockPeak, ok := rawBlockPeak.(uint64); ok {
		return blockPeak, nil
	}
	return 0, nil
}

// GetBlockquick returns block headers used for blockquick algorithm
func (client *Client) GetBlockquick(lastValid uint64, windowSize uint64) ([]blockquick.BlockHeader, error) {
	rawSequence, err := client.CallContext("getblockquick2", lastValid, windowSize)
	if err != nil {
		return nil, err
	}
	if sequence, ok := rawSequence.([]uint64); ok {
		return client.GetBlockHeadersUnsafe2(sequence)
	}
	return nil, nil
}

// GetBlockHeaderUnsafe returns an unchecked block header from the server
func (client *Client) GetBlockHeaderUnsafe(blockNum uint64) (bh blockquick.BlockHeader, err error) {
	var rawHeader interface{}
	rawHeader, err = client.CallContext("getblockheader2", blockNum)
	if err != nil {
		return
	}
	if blockHeader, ok := rawHeader.(blockquick.BlockHeader); ok {
		bh = blockHeader
		return
	}
	return
}

// GetBlockHeadersUnsafe2 returns a range of block headers
// TODO: use copy instead reference of BlockHeader
func (client *Client) GetBlockHeadersUnsafe2(blockNumbers []uint64) ([]blockquick.BlockHeader, error) {
	count := len(blockNumbers)
	headersCount := 0
	responses := make(map[uint64]blockquick.BlockHeader, count)
	mx := sync.Mutex{}
	wg := sync.WaitGroup{}
	wg.Add(count)
	errorMessages := []string{}

	for _, i := range blockNumbers {
		go func(bn uint64) {
			defer wg.Done()
			header, err := client.GetBlockHeaderUnsafe(bn)
			if err != nil {
				mx.Lock()
				errorMessages = append(errorMessages, fmt.Sprintf("block %v: %v", bn, err.Error()))
				mx.Unlock()
				return
			}
			mx.Lock()
			headersCount++
			responses[bn] = header
			mx.Unlock()
		}(i)
	}
	wg.Wait()

	if headersCount != count {
		return []blockquick.BlockHeader{}, fmt.Errorf("failed fetching some blocks: %v", strings.Join(errorMessages, ", "))
	}

	// copy responses to headers
	headers := make([]blockquick.BlockHeader, headersCount)
	for i, bn := range blockNumbers {
		if bh, ok := responses[bn]; ok {
			headers[i] = bh
		}
	}
	return headers, nil
}

// GetBlockHeaderValid returns a validated recent block header
// (only available for the last windowsSize blocks)
func (client *Client) GetBlockHeaderValid(blockNum uint64) blockquick.BlockHeader {
	var bq *blockquick.Window
	client.callTimeout(func() { bq = client.bq })
	if bq != nil {
		return bq.GetBlockHeader(blockNum)
	}
	return blockquick.BlockHeader{}
}

// GetBlockHeadersUnsafe returns a consecutive range of block headers
func (client *Client) GetBlockHeadersUnsafe(blockNumMin uint64, blockNumMax uint64) ([]blockquick.BlockHeader, error) {
	if blockNumMin > blockNumMax {
		return nil, fmt.Errorf("GetBlockHeadersUnsafe(): blockNumMin needs to be <= max")
	}
	count := blockNumMax - blockNumMin + 1
	blockNumbers := make([]uint64, 0, count)
	for i := blockNumMin; i <= blockNumMax; i++ {
		blockNumbers = append(blockNumbers, uint64(i))
	}
	return client.GetBlockHeadersUnsafe2(blockNumbers)
}

// GetBlock returns block
// TODO: make sure this rpc works (disconnect from server)
func (client *Client) GetBlock(blockNum uint64) (interface{}, error) {
	return client.CallContext("getblock", blockNum)
}

// GetObject returns network object for device
func (client *Client) GetObject(deviceID [20]byte) (*edge.DeviceTicket, error) {
	if len(deviceID) != 20 {
		return nil, fmt.Errorf("device ID must be 20 bytes")
	}
	// encDeviceID := util.EncodeToString(deviceID[:])
	rawObject, err := client.CallContext("getobject", deviceID[:])
	if err != nil {
		return nil, err
	}
	if device, ok := rawObject.(*edge.DeviceTicket); ok {
		if device.Version != 2 {
			device.BlockHash, err = client.ResolveBlockHash(device.BlockNumber)
		}
		return device, err
	}
	if err, ok := rawObject.(error); ok {
		return nil, err
	}
	return nil, fmt.Errorf("unknown object type")
}

// GetNode returns network address for node
func (client *Client) GetNode(nodeID [20]byte) (*edge.ServerObj, error) {
	rawNode, err := client.CallContext("getnode", nodeID[:])
	if err != nil {
		return nil, err
	}
	if obj, ok := rawNode.(*edge.ServerObj); ok {
		return obj, nil
	}
	return nil, fmt.Errorf("GetNode(): parseerror")
}

// Greet Initiates the connection
// TODO: test compression flag
func (client *Client) greet() error {
	_, err := client.CastContext(nil, "hello", uint64(1001))
	if err != nil {
		return err
	}
	// In case the server does not request a ticket, we will submit one after 10 seconds
	go func() {
		time.Sleep(10 * time.Second)
		s := client.s
		if s != nil && client.lastTicket == nil {
			client.SubmitTicketForUsage(big.NewInt(int64(s.TotalBytes())))
		}
	}()
	return nil
}

// SubmitTicketForUsage submits a ticket covering at least minBytes.
func (client *Client) SubmitTicketForUsage(minBytes *big.Int) {
	if minBytes == nil {
		return
	}
	if minBytes.Sign() < 0 {
		client.Log().Warn("ticket_request has negative usage: %s", minBytes.String())
		return
	}
	if !minBytes.IsUint64() {
		client.Log().Warn("ticket_request usage too large: %s", minBytes.String())
		return
	}

	client.srv.Cast(func() {
		if client.bq == nil || client.closed.Load() || client.s == nil {
			return
		}
		minUsage := minBytes.Uint64() + ticketBound
		current := client.s.TotalBytes()
		if minUsage > current {
			client.Log().Debug("ticket_request updating total bytes current=%d requested=%d", current, minUsage)
			client.s.setTotalBytes(minUsage)
		}

		chainID := client.config.TicketChainID()
		go client.createAndSubmitTicket(chainID, minUsage, false)
	})
}

func (client *Client) createAndSubmitTicket(chainID, minUsage uint64, isRetry bool) {
	head, err := client.ticketChainHead(chainID)
	if err != nil {
		client.Log().Error("failed to create new ticket: %v", err)
		return
	}

	client.srv.Cast(func() {
		if client.bq == nil || client.closed.Load() || client.s == nil {
			return
		}
		ticket, err := client.newTicket(chainID, head, minUsage)
		if err != nil {
			client.Log().Error("failed to create new ticket: %v", err)
			return
		}
		if err := client.submitTicket(ticket, isRetry); err != nil {
			client.Log().Error("failed to submit ticket: %v", err)
			return
		}
		client.lastTicket = ticket
	})
}

// HandleTicketRequest responds to a server ticket request.
func (client *Client) HandleTicketRequest(req *edge.TicketRequest) {
	if req == nil {
		return
	}
	if req.Err != nil {
		client.Log().Error("Failed to decode ticket_request: %v", req.Err.Error())
		return
	}
	if req.Usage == nil {
		client.Log().Warn("ticket_request missing usage")
		return
	}
	client.Log().Debug("ticket_request usage=%s", req.Usage.String())
	if client.s != nil {
		client.Log().Debug("ticket_request current_total_bytes=%d", client.s.TotalBytes())
	}
	client.SubmitTicketForUsage(req.Usage)
}

// SignTransaction return signed transaction
func (client *Client) SignTransaction(tx *edge.Transaction) (err error) {
	var privKey *ecdsa.PrivateKey
	timeout := client.callTimeout(func() {
		privKey, err = client.s.GetClientPrivateKey()
	})
	if err != nil {
		return err
	}
	if timeout != nil {
		return timeout
	}
	return tx.Sign(privKey)
}

// SignDigestRSV signs a 32-byte digest and returns an RSV-formatted signature.
func (client *Client) SignDigestRSV(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, fmt.Errorf("invalid digest length: %d", len(digest))
	}
	var (
		sig []byte
		err error
	)
	timeout := client.callTimeout(func() {
		if client.s == nil {
			err = fmt.Errorf("client ssl not initialized")
			return
		}
		privKey, keyErr := client.s.GetClientPrivateKey()
		if keyErr != nil {
			err = keyErr
			return
		}
		sig, err = gethCrypto.Sign(digest, privKey)
	})
	if err != nil {
		return nil, err
	}
	if timeout != nil {
		return nil, timeout
	}
	if len(sig) != 65 {
		return nil, fmt.Errorf("invalid signature length: %d", len(sig))
	}
	return sig, nil
}

// SapphireRPC forwards a JSON-RPC method call to the connected relay's Sapphire RPC path.
func (client *Client) SapphireRPC(method string, params interface{}) (json.RawMessage, error) {
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("failed to encode sapphire rpc params for %s: %w", method, err)
	}
	rawResp, err := client.CallContext("sapphire:rpc", method, string(paramsJSON))
	if err != nil {
		return nil, fmt.Errorf("sapphire rpc %s call failed: %w", method, err)
	}
	var payload []byte
	switch v := rawResp.(type) {
	case []byte:
		payload = v
	case string:
		payload = []byte(v)
	default:
		return nil, fmt.Errorf("sapphire rpc %s returned unsupported payload type %T", method, rawResp)
	}
	return parseSapphireRPCResult(method, payload)
}

func parseSapphireRPCResult(method string, payload []byte) (json.RawMessage, error) {
	type envelope struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	// Relay returns a full JSON-RPC envelope; callers want either a concrete "result"
	// or a surfaced upstream error so decoding stays centralized here.
	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, fmt.Errorf("failed to decode sapphire rpc %s response: %w", method, err)
	}
	jsonNull := []byte("null")
	trimmedErr := bytes.TrimSpace(env.Error)
	if len(trimmedErr) > 0 && !bytes.Equal(trimmedErr, jsonNull) {
		return nil, fmt.Errorf("sapphire rpc %s error: %s", method, string(trimmedErr))
	}
	trimmedResult := bytes.TrimSpace(env.Result)
	if len(trimmedResult) == 0 || bytes.Equal(trimmedResult, jsonNull) {
		return nil, fmt.Errorf("sapphire rpc %s missing result", method)
	}
	return env.Result, nil
}

// newTicket creates a ticket from the supplied chain head, applying minUsage and
// epoch-rollover counter resets BEFORE signing.
func (client *Client) newTicket(chainID uint64, head edge.BlockReference, minUsage uint64) (*edge.DeviceTicket, error) {
	serverID, err := client.s.GetServerID()
	if err != nil {
		return nil, err
	}

	// Reset session byte/connection counters when crossing a ticket v2 epoch boundary
	// so prior-epoch cumulative usage does not carry into the new epoch.
	if chainID != config.DiodeChainID && client.lastTicket != nil && client.lastTicket.Version == 2 {
		nextEpoch := edge.TicketEpochFromTimestamp(head.Timestamp)
		if nextEpoch == 0 {
			nextEpoch = 1
		}
		if client.lastTicket.Epoch != nextEpoch {
			client.Log().Info("ticket epoch rolled over %d -> %d; resetting counters", client.lastTicket.Epoch, nextEpoch)
			client.s.setTotalBytes(ticketBound)
			client.s.totalConnections = 1
			minUsage = 0
		}
	}

	total := client.s.TotalBytes()
	if total < minUsage {
		total = minUsage
		client.s.setTotalBytes(total)
	}
	client.s.UpdateCounter(total)

	ticket := &edge.DeviceTicket{
		ServerID:         serverID,
		FleetAddr:        client.config.TicketFleetAddr(),
		TotalConnections: big.NewInt(int64(client.s.TotalConnections())),
		TotalBytes:       big.NewInt(int64(total)),
		LocalAddr:        []byte{},
	}

	prim, secd := client.clientMan.PeekNearestAddresses()
	preferred := edge.PreferredTicketServers(serverID, prim, secd)
	if err := applyTicketChainReference(ticket, chainID, head, preferred); err != nil {
		return nil, err
	}

	if err := ticket.ValidateValues(); err != nil {
		return nil, err
	}
	privKey, err := client.s.GetClientPrivateKey()
	if err != nil {
		return nil, err
	}
	err = ticket.Sign(privKey)
	if err != nil {
		return nil, err
	}
	if !ticket.ValidateDeviceSig(client.config.ClientAddr) {
		return nil, fmt.Errorf("ticket not verifiable")
	}

	return ticket, nil
}

// SubmitTicket submit ticket to server
func (client *Client) submitTicket(ticket *edge.DeviceTicket, isRetry bool) error {
	args := ticket.SubmitArgs()
	call, err := client.CastContext(nil, ticket.SubmitMethod(), args...)
	if err != nil {
		return fmt.Errorf("failed to submit ticket: %v", err)
	}
	go func() {
		resp, err := client.waitResponse(call)
		if err != nil {
			client.Log().Error("failed to confirm ticket submission: %v", err)
			return
		}

		if lastTicket, ok := resp.(edge.DeviceTicket); ok {
			if lastTicket.Err == edge.ErrTicketTooLow {
				ssl := client.s
				sid, _ := ssl.GetServerID()
				lastTicket.ApplyTooLowContext(sid, ticket.FleetAddr)

				if !lastTicket.ValidateDeviceSig(client.config.ClientAddr) {
					lastTicket.LocalAddr = util.DecodeForce(lastTicket.LocalAddr)
					client.Log().Warn("received fake ticket.. last_ticket=%v", lastTicket)
				} else {
					client.Log().Debug("insufficient ticket, resending... last_ticket=%v", lastTicket)
					ssl.totalConnections = lastTicket.TotalConnections.Uint64() + 1
					client.SubmitTicketForUsage(lastTicket.TotalBytes)
				}
			} else if lastTicket.Err == edge.ErrTicketTooOld {
				client.Log().Info("received too old ticket; refreshing chain head cache")
				if ticket.ChainID == config.BaseChainID {
					client.invalidateBaseHeadCache()
				}
				if !isRetry {
					minUsage := uint64(0)
					if ticket.TotalBytes != nil && ticket.TotalBytes.IsUint64() {
						minUsage = ticket.TotalBytes.Uint64()
					}
					go client.createAndSubmitTicket(client.config.TicketChainID(), minUsage, true)
				}
			}
		}
	}()
	return err
}

// PortOpen call portopen RPC
func (client *Client) PortOpen(deviceID [20]byte, port int, portName string, mode string) (*edge.PortOpen, error) {
	portOpen, err := client.doPortOpen(deviceID, portName, mode)
	if portOpen != nil {
		return portOpen, nil
	}
	if port < 65536 {
		var b [2]byte
		b[0] = byte(port / 256)
		b[1] = byte(port % 256)
		portName = string(b[:])
		return client.doPortOpen(deviceID, portName, mode)
	}
	return portOpen, err
}

// PortOpen2 call portopen2 RPC
func (client *Client) PortOpen2(deviceID [20]byte, portName string, flags string) (*edge.PortOpen2, error) {
	rawPortOpen, err := client.CallContext("portopen2", deviceID[:], portName, flags)
	if err != nil {
		if len(err.Error()) == 4 {
			err = errPortOpenTimeout
		}
		return nil, err
	}
	if portOpen, ok := rawPortOpen.(*edge.PortOpen2); ok {
		return portOpen, nil
	}
	return nil, nil
}

func (client *Client) doPortOpen(deviceID [20]byte, portName string, mode string) (*edge.PortOpen, error) {
	rawPortOpen, err := client.CallContext("portopen", deviceID[:], portName, mode)
	if err != nil {
		// if error string is 4 bytes string, it's the timeout error from server
		if len(err.Error()) == 4 {
			err = errPortOpenTimeout
		}
		return nil, err
	}
	if portOpen, ok := rawPortOpen.(*edge.PortOpen); ok {
		return portOpen, nil
	}
	return nil, nil
}

// ResponsePortOpen response portopen request
func (client *Client) ResponsePortOpen(portOpen *edge.PortOpen, err error) error {
	if err != nil {
		_, err = client.RespondContext(portOpen.RequestID, "error", "portopen", portOpen.Ref, err.Error())
	} else {
		_, err = client.RespondContext(portOpen.RequestID, "response", "portopen", portOpen.Ref, "ok")
	}
	if err != nil {
		return err
	}
	return nil
}

// ResponsePortOpen2 response portopen2 request
func (client *Client) ResponsePortOpen2(portOpen *edge.PortOpen2, err error) error {
	physicalPort := uint64(portOpen.PhysicalPort)
	if err != nil {
		_, err = client.RespondContext(portOpen.RequestID, "error", "portopen2", physicalPort, err.Error())
	} else {
		_, err = client.RespondContext(portOpen.RequestID, "response", "portopen2", physicalPort, "ok")
	}
	if err != nil {
		return err
	}
	return nil
}

// CastPortClose cast portclose RPC
func (client *Client) CastPortClose(ref string) (err error) {
	_, err = client.CastContext(nil, "portclose", ref)
	return err
}

// PortClose portclose RPC
func (client *Client) PortClose(ref string) (interface{}, error) {
	return client.CallContext("portclose", ref)
}

// Ping call ping RPC
func (client *Client) Ping() (interface{}, error) {
	return client.CallContext("ping")
}

// SendTransaction send signed transaction to server
func (client *Client) SendTransaction(tx *edge.Transaction) (result bool, err error) {
	var encodedRLPTx []byte
	var res interface{}
	var ok bool
	err = client.SignTransaction(tx)
	if err != nil {
		return
	}
	encodedRLPTx, err = tx.ToRLP()
	if err != nil {
		return
	}
	res, err = client.CallContext("sendtransaction", encodedRLPTx)
	if res, ok = res.(string); ok {
		result = res == "ok"
		if !result {
			err = errSendTransactionFailed
		}
		return
	}
	return
}

// GetAccount returns account information: nonce, balance, storage root, code
func (client *Client) GetAccount(blockNumber uint64, account [20]byte) (*edge.Account, error) {
	rawAccount, err := client.CallContext("getaccount", blockNumber, account[:])
	if err != nil {
		return nil, err
	}
	if account, ok := rawAccount.(*edge.Account); ok {
		return account, nil
	}
	return nil, nil
}

// GetStateRoots returns state roots
func (client *Client) GetStateRoots(blockNumber uint64) (*edge.StateRoots, error) {
	rawStateRoots, err := client.CallContext("getstateroots", blockNumber)
	if err != nil {
		return nil, err
	}
	if stateRoots, ok := rawStateRoots.(*edge.StateRoots); ok {
		return stateRoots, nil
	}
	return nil, nil
}

// GetValidAccount returns valid account information: nonce, balance, storage root, code
func (client *Client) GetValidAccount(blockNumber uint64, account [20]byte) (*edge.Account, error) {
	if blockNumber <= 0 {
		bn, _ := client.LastValid()
		blockNumber = uint64(bn)
	}
	act, err := client.GetAccount(blockNumber, account)
	if err != nil {
		return nil, err
	}
	sts, err := client.GetStateRoots(blockNumber)
	if err != nil {
		return nil, err
	}
	if uint64(sts.Find(act.StateRoot())) == act.StateTree().Modulo {
		return act, nil
	}
	return nil, nil
}

// GetAccountNonce returns the nonce of the given account, or 0
func (client *Client) GetAccountNonce(blockNumber uint64, account [20]byte) uint64 {
	act, _ := client.GetValidAccount(blockNumber, account)
	if act == nil {
		return 0
	}
	return uint64(act.Nonce)
}

// GetAccountValue returns account storage value
func (client *Client) GetAccountValue(blockNumber uint64, account [20]byte, rawKey []byte) (*edge.AccountValue, error) {
	if blockNumber <= 0 {
		bn, _ := client.LastValid()
		blockNumber = uint64(bn)
	}
	// pad key to 32 bytes
	key := util.PaddingBytesPrefix(rawKey, 0, 32)
	rawAccountValue, err := client.CallContext("getaccountvalue", blockNumber, account[:], key)
	if err != nil {
		return nil, err
	}
	if accountValue, ok := rawAccountValue.(*edge.AccountValue); ok {
		return accountValue, nil
	}
	return nil, nil
}

func storageWordToAddress(raw []byte) (Address, error) {
	var addr Address
	if len(raw) > 32 {
		return addr, fmt.Errorf("storage word too long: %d bytes", len(raw))
	}
	if len(raw) == 0 {
		return addr, nil
	}
	if len(raw) <= len(addr) {
		copy(addr[len(addr)-len(raw):], raw)
		return addr, nil
	}
	copy(addr[:], raw[len(raw)-len(addr):])
	return addr, nil
}

func (client *Client) GetBaseAccountValueRaw(account [20]byte, rawKey []byte) ([]byte, error) {
	// pad key to 32 bytes
	key := util.PaddingBytesPrefix(rawKey, 0, 32)
	rawAccountValue, err := client.CallContext("base:getaccountvalue", "latest", account[:], key)
	if err != nil {
		return nil, err
	}
	if accountValue, ok := rawAccountValue.([]byte); ok {
		return accountValue, nil
	}
	return nil, fmt.Errorf("base account value has unexpected type %T", rawAccountValue)
}

func (client *Client) getBaseAccountValuesRaw(account [20]byte, rawKeys [][]byte) ([][]byte, []error) {
	raws := make([][]byte, len(rawKeys))
	errs := make([]error, len(rawKeys))
	if len(rawKeys) == 0 {
		return raws, errs
	}

	var wg sync.WaitGroup
	for i, rawKey := range rawKeys {
		wg.Add(1)
		go func(i int, rawKey []byte) {
			defer wg.Done()
			raws[i], errs[i] = client.GetBaseAccountValueRaw(account, rawKey)
		}(i, rawKey)
	}
	wg.Wait()
	return raws, errs
}

func (client *Client) GetBaseAccountValueInt(addr [20]byte, key []byte) *big.Int {
	raw, err := client.GetBaseAccountValueRaw(addr, key)
	ret := big.NewInt(0)
	if err != nil {
		return ret
	}
	ret.SetBytes(raw)
	return ret
}

func (client *Client) GetBaseAccountValueAddress(addr [20]byte, key []byte) Address {
	raw, err := client.GetBaseAccountValueRaw(addr, key)
	if err != nil {
		return Address{}
	}
	address, err := storageWordToAddress(raw)
	if err != nil {
		return Address{}
	}
	return address
}

// GetAccountValueInt returns account value as Integer
func (client *Client) GetAccountValueInt(blockNumber uint64, addr [20]byte, key []byte) *big.Int {
	raw, err := client.GetAccountValueRaw(blockNumber, addr, key)
	ret := big.NewInt(0)
	if err != nil {
		return ret
	}
	ret.SetBytes(raw)
	return ret
}

func (client *Client) GetAccountValueAddress(blockNumber uint64, addr [20]byte, key []byte) Address {
	raw, err := client.GetAccountValueRaw(blockNumber, addr, key)
	var address util.Address
	if err == nil {
		copy(address[:], raw[12:])
	}
	return address
}

// GetAccountValueRaw returns account value
func (client *Client) GetAccountValueRaw(blockNumber uint64, addr [20]byte, key []byte) ([]byte, error) {
	if blockNumber <= 0 {
		bn, _ := client.LastValid()
		blockNumber = uint64(bn)
	}
	acv, err := client.GetAccountValue(blockNumber, addr, key)
	if err != nil {
		return NullData, err
	}
	// get account roots
	acr, err := client.GetAccountRoots(blockNumber, addr)
	if err != nil {
		return NullData, err
	}
	acvTree := acv.AccountTree()
	// Verify the calculated proof value matches the specific known root
	if acr.Find(acv.AccountRoot()) != int(acvTree.Modulo) {
		client.config.Logger.Error("Received wrong merkle proof %v != %v", acr.Find(acv.AccountRoot()), int(acvTree.Modulo))
		// fmt.Printf("key := %#v\n", key)
		// fmt.Printf("roots := %#v\n", acr)
		// fmt.Printf("rawTestTree := %#v\n", acvTree.RawTree)
		return NullData, fmt.Errorf("wrong merkle proof")
	}
	raw, err := acvTree.Get(key)
	if err != nil {
		return NullData, err
	}
	return raw, nil
}

func (client *Client) getAccountValuesRaw(blockNumber uint64, addr [20]byte, rawKeys [][]byte) ([][]byte, []error) {
	if blockNumber <= 0 {
		bn, _ := client.LastValid()
		blockNumber = uint64(bn)
	}
	raws := make([][]byte, len(rawKeys))
	errs := make([]error, len(rawKeys))
	if len(rawKeys) == 0 {
		return raws, errs
	}

	keys := make([][]byte, len(rawKeys))
	values := make([]*edge.AccountValue, len(rawKeys))
	var roots *edge.AccountRoots
	var rootsErr error

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		roots, rootsErr = client.GetAccountRoots(blockNumber, addr)
	}()

	for i, rawKey := range rawKeys {
		keys[i] = util.PaddingBytesPrefix(rawKey, 0, 32)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			values[i], errs[i] = client.GetAccountValue(blockNumber, addr, keys[i])
		}(i)
	}
	wg.Wait()

	for i, acv := range values {
		if errs[i] != nil {
			raws[i] = NullData
			continue
		}
		if rootsErr != nil {
			raws[i] = NullData
			errs[i] = rootsErr
			continue
		}
		if acv == nil || roots == nil {
			raws[i] = NullData
			errs[i] = fmt.Errorf("empty account value")
			continue
		}
		acvTree := acv.AccountTree()
		// Verify the calculated proof value matches the specific known root.
		if roots.Find(acv.AccountRoot()) != int(acvTree.Modulo) {
			client.config.Logger.Error("Received wrong merkle proof %v != %v", roots.Find(acv.AccountRoot()), int(acvTree.Modulo))
			errs[i] = fmt.Errorf("wrong merkle proof")
			raws[i] = NullData
			continue
		}
		raws[i], errs[i] = acvTree.Get(keys[i])
		if errs[i] != nil {
			raws[i] = NullData
		}
	}
	return raws, errs
}

// GetAccountRoots returns account state roots
func (client *Client) GetAccountRoots(blockNumber uint64, account [20]byte) (*edge.AccountRoots, error) {
	if blockNumber <= 0 {
		bn, _ := client.LastValid()
		blockNumber = uint64(bn)
	}
	rawAccountRoots, err := client.CallContext("getaccountroots", blockNumber, account[:])
	if err != nil {
		return nil, err
	}
	if accountRoots, ok := rawAccountRoots.(*edge.AccountRoots); ok {
		return accountRoots, nil
	}
	return nil, nil
}

// ResolveReverseBNS resolves the (primary) destination of the BNS entry
func (client *Client) ResolveReverseBNS(addr Address) (name string, err error) {
	key := contract.BNSReverseEntryLocation(addr)
	raw, err := client.GetAccountValueRaw(0, contract.BNSAddr, key)
	if err != nil {
		return name, err
	}

	size := binary.BigEndian.Uint16(raw[len(raw)-2:])
	if size%2 == 0 {
		size = size / 2
		if size > 30 {
			return name, fmt.Errorf("found invalid string")
		}
		return string(raw[:size]), nil
	}
	// Todo fetch additional string parts
	return string(raw[:30]), nil
}

func (client *Client) GetCacheOrResolveBNS(deviceName string) ([]Address, error) {
	return client.pool.GetCacheOrResolveBNS(deviceName, client)
}

func (client *Client) GetCacheOrResolvePeers(deviceName string) ([]Address, error) {
	return client.pool.GetCacheOrResolvePeers(deviceName, client)
}

func (client *Client) GetCacheOrResolveAllPeersOfAddrs(addrs Address) ([]Address, error) {
	return client.pool.GetCacheOrResolveAllPeersOfAddrs(addrs, client)
}

// ResolveBNS resolves the (primary) destination of the BNS entry
func (client *Client) ResolveBNS(name string) (addr []Address, err error) {
	if baseName, ok := externalBNSName(name); ok {
		return client.ResolveBaseBNS(baseName)
	}

	if strings.HasSuffix(name, ".diode") {
		name = strings.TrimSuffix(name, ".diode")
		return client.ResolveDiodeBNS(name)
	}

	if addr, err = client.ResolveDiodeBNS(name); err != nil {
		return client.ResolveBaseBNS(name)
	}

	return addr, nil
}

func (client *Client) ResolveDiodeBNS(name string) (addr []Address, err error) {
	client.Log().Info("Resolving BNS: %s", name)
	name = strings.ToLower(name)
	for _, v := range client.config.SBlockdomains {
		blockedDomain := strings.ToLower(v)
		if blockedDomain == name {
			client.Log().Error("Aborting domain: %s", name)
			return nil, HttpError{403, fmt.Errorf("domain %s is not allowed", name)}
		}
	}

	arrayKey := contract.BNSDestinationArrayLocation(name)
	size := int(client.GetAccountValueInt(0, contract.BNSAddr, arrayKey).Uint64())

	// Todo remove once memory issue is found
	if size > 128 {
		client.Log().Error("Read invalid BNS entry count: %d", size)
		size = 0
	}

	// Fallback for old style DNS entries
	if size == 0 {
		key := contract.BNSEntryLocation(name)
		raw, err := client.GetAccountValueRaw(0, contract.BNSAddr, key)
		if err != nil {
			return addr, err
		}

		addr = make([]util.Address, 1)
		copy(addr[0][:], raw[12:])
		if addr[0] == [20]byte{} {
			return addr, errEmptyBNSresult
		}
		return addr, nil
	}

	for i := 0; i < size; i++ {
		key := contract.BNSDestinationArrayElementLocation(name, int(i))
		raw, err := client.GetAccountValueRaw(0, contract.BNSAddr, key)
		if err != nil {
			client.Log().Error("Read invalid BNS record offset: %d %v (%v)", i, err, string(raw))
			continue
		}

		var address util.Address
		copy(address[:], raw[12:])
		addr = append(addr, address)
	}
	if len(addr) == 0 {
		return addr, errEmptyBNSresult
	}
	return addr, nil
}

// externalBNSName strips a Base BNS suffix. The retired ".glmr" suffix
// selects that same registry.
func externalBNSName(name string) (string, bool) {
	switch {
	case strings.HasSuffix(name, ".base"):
		return strings.TrimSuffix(name, ".base"), true
	case strings.HasSuffix(name, ".glmr"):
		return strings.TrimSuffix(name, ".glmr"), true
	default:
		return "", false
	}
}

func (client *Client) ResolveBaseBNS(name string) (addr []Address, err error) {
	client.Log().Info("Resolving Base BNS: %s", name)
	name = strings.ToLower(name)
	for _, v := range client.config.SBlockdomains {
		blockedDomain := strings.ToLower(v)
		if blockedDomain == name {
			client.Log().Error("Aborting domain: %s", name)
			return nil, HttpError{403, fmt.Errorf("domain %s is not allowed", name)}
		}
	}

	arrayKey := contract.BNSDestinationArrayLocation(name)
	size := client.GetBaseAccountValueInt(contract.BaseBNSAddr, arrayKey)

	var intSize int64
	if !size.IsInt64() || size.Int64() < 0 || size.Int64() > 128 {
		client.Log().Error("Read invalid BNS entry count: %s", size.String())
	} else {
		intSize = size.Int64()
	}

	// Fallback for old style DNS entries
	if intSize == 0 {
		key := contract.BNSEntryLocation(name)
		raw, err := client.GetBaseAccountValueRaw(contract.BaseBNSAddr, key)
		if err != nil {
			return addr, err
		}

		decoded, err := storageWordToAddress(raw)
		if err != nil {
			return addr, err
		}
		if decoded == [20]byte{} {
			return []util.Address{decoded}, errEmptyBNSresult
		}
		return []util.Address{decoded}, nil
	}

	for i := int64(0); i < intSize; i++ {
		key := contract.BNSDestinationArrayElementLocation(name, int(i))
		raw, err := client.GetBaseAccountValueRaw(contract.BaseBNSAddr, key)
		if err != nil {
			client.Log().Error("Read invalid BNS record offset: %d %v (%v)", i, err, string(raw))
			continue
		}

		address, err := storageWordToAddress(raw)
		if err != nil {
			client.Log().Error("Read invalid BNS record offset: %d %v", i, err)
			continue
		}
		addr = append(addr, address)
	}
	if len(addr) == 0 {
		return addr, errEmptyBNSresult
	}
	return addr, nil
}

// ResolveBNSOwner resolves the owner of the BNS entry
func (client *Client) ResolveBNSOwner(name string) (addr Address, err error) {
	if baseName, ok := externalBNSName(name); ok {
		return client.ResolveBaseBNSOwner(baseName)
	}

	if strings.HasSuffix(name, ".diode") {
		name = strings.TrimSuffix(name, ".diode")
		return client.ResolveDiodeBNSOwner(name)
	}

	if addr, err = client.ResolveDiodeBNSOwner(name); err != nil {
		return client.ResolveBaseBNSOwner(name)
	}

	return addr, nil
}

// ResolveDiodeBNSOwner resolves the owner of a Diode L1 BNS entry.
func (client *Client) ResolveDiodeBNSOwner(name string) (addr Address, err error) {
	name = strings.ToLower(name)
	key := contract.BNSOwnerLocation(name)
	raw, err := client.GetAccountValueRaw(0, contract.BNSAddr, key)
	if err != nil {
		return [20]byte{}, err
	}

	addr, err = storageWordToAddress(raw)
	if err != nil {
		return [20]byte{}, err
	}
	if addr == [20]byte{} {
		return [20]byte{}, errEmptyBNSresult
	}
	return addr, nil
}

// ResolveBaseBNSOwner resolves the owner of a Base BNS entry.
func (client *Client) ResolveBaseBNSOwner(name string) (addr Address, err error) {
	name = strings.ToLower(name)
	key := contract.BNSOwnerLocation(name)
	raw, err := client.GetBaseAccountValueRaw(contract.BaseBNSAddr, key)
	if err != nil {
		return [20]byte{}, err
	}

	addr, err = storageWordToAddress(raw)
	if err != nil {
		return [20]byte{}, err
	}
	if addr == [20]byte{} {
		return [20]byte{}, errEmptyBNSresult
	}
	return addr, nil
}

// ResolveBlockHash resolves a missing blockhash by blocknumber
func (client *Client) ResolveBlockHash(blockNumber uint64) (blockHash []byte, err error) {
	if blockNumber == 0 {
		return
	}
	var bq *blockquick.Window
	client.callTimeout(func() { bq = client.bq })
	var blockHeader blockquick.BlockHeader
	if bq != nil {
		blockHeader = bq.GetBlockHeader(blockNumber)
	}
	if blockHeader.Number() == 0 {
		lvbn, _ := client.LastValid()
		client.Log().Debug("Validating ticket based on unchecked block %v %v", blockNumber, lvbn)
		blockHeader, err = client.GetBlockHeaderUnsafe(blockNumber)
		if err != nil {
			return
		}
	}
	hash := blockHeader.Hash()
	blockHash = hash[:]
	return
}

// ResolveMembers a multisig
// ResolveMembers resolves the members of a given address.
// It retrieves the owner and other member addresses associated with the given address.
// If there is no contract associated with the address, it assumes the address is a normal address.
// It returns a slice of addresses and an error, if any.
func (client *Client) ResolveMembers(members Address) (addr []Address, err error) {
	client.Log().Info("Resolving Members: %s", members.HexString())
	if members == [20]byte{} {
		return
	}

	addr, err = client.ResolveDiodeMembers(members)
	if err == nil && len(addr) > 0 {
		return
	}

	addr, err = client.ResolveBaseMembers(members)
	if err != nil {
		return []Address{}, err
	}

	if len(addr) == 0 {
		return append(addr, members), nil
	}

	return addr, nil
}

func (client *Client) ResolveDiodeMembers(members Address) (addr []Address, err error) {
	blockNumber, _ := client.LastValid()

	raws, errs := client.getAccountValuesRaw(blockNumber, members, [][]byte{
		contract.OwnerLocation(),
		contract.MemberIndex(),
	})

	var owner Address
	if errs[0] == nil {
		copy(owner[:], raws[0][12:])
	}
	if owner != [20]byte{} {
		addr = append(addr, owner)
	}

	size := 0
	if errs[1] == nil {
		size = int(new(big.Int).SetBytes(raws[1]).Uint64())
	}

	// Safety belt, to protect against unreasonable allocation.
	if size > 128 {
		client.Log().Error("Read invalid member entry count: %d", size)
		size = 0
	}

	keys := make([][]byte, size)
	for i := range keys {
		keys[i] = contract.MemberLocation(i)
	}
	raws, errs = client.getAccountValuesRaw(blockNumber, members, keys)
	for i := 0; i < size; i++ {
		var address Address
		if errs[i] == nil {
			copy(address[:], raws[i][12:])
		}
		if address != owner && address != [20]byte{} {
			addr = append(addr, address)
		}
	}
	return addr, nil
}

func (client *Client) ResolveBaseMembers(members Address) (addr []Address, err error) {
	raws, errs := client.getBaseAccountValuesRaw(members, [][]byte{
		contract.OwnerLocation(),
		contract.MemberIndex(),
	})
	if errs[0] != nil {
		return nil, errs[0]
	}
	if errs[1] != nil {
		return nil, errs[1]
	}

	owner, err := storageWordToAddress(raws[0])
	if err != nil {
		return nil, err
	}
	if owner != [20]byte{} {
		addr = append(addr, owner)
	}

	count := new(big.Int).SetBytes(raws[1])
	size := 0
	// Safety belt, to protect against unreasonable allocation.
	if !count.IsUint64() || count.Uint64() > 128 {
		client.Log().Error("Read invalid member entry count: %s", count.String())
	} else {
		size = int(count.Uint64())
	}

	keys := make([][]byte, size)
	for i := range keys {
		keys[i] = contract.MemberLocation(i)
	}
	raws, errs = client.getBaseAccountValuesRaw(members, keys)
	for i := 0; i < size; i++ {
		if errs[i] != nil {
			return nil, errs[i]
		}
		address, err := storageWordToAddress(raws[i])
		if err != nil {
			return nil, err
		}
		if address != owner && address != [20]byte{} {
			addr = append(addr, address)
		}
	}
	return addr, nil
}

// Resolve Account type of the given address. Types are: driveMember, user or Drive
// users are the normal addresses, identifed by trying to get member account value raw. GetAccountValueRaw returns err when user address is given.
// driveMember are the members of the Drive contract, identified by trying to get member account value raw of the resolved members of the given address. GetAccountValueRaw returns err for the member addresses of the given address when driveMember address is given.
// Drive are the drive contract addresses, identified by trying to get member account value raw of the resolved members of the given address. GetAccountValueRaw returns members array for the member addresses of the given address when drive address is given.
func (client *Client) ResolveAccountType(addr Address) (string, error) {
	client.Log().Info("Resolving Account Type of: %s", addr.HexString())
	addrType, err := client.ResolveDiodeAccountType(addr)
	if addrType == "user" {
		addrType, err = client.ResolveBaseAccountType(addr)
	}
	return addrType, err
}

func (client *Client) ResolveBaseAccountType(addr Address) (string, error) {
	rawOwner, err := client.GetBaseAccountValueRaw(addr, contract.OwnerLocation())
	if err != nil {
		return "", err
	}
	owner, err := storageWordToAddress(rawOwner)
	if err != nil {
		return "", err
	}
	if owner == [20]byte{} {
		return "user", nil
	}

	rawMember, err := client.GetBaseAccountValueRaw(addr, contract.MemberLocation(0))
	if err != nil {
		//error resolving members of the given address
		client.Log().Error("Read invalid Member record offset: %d %v (%v)", 0, err, string(rawMember))
		return "", err
	}
	memberAddr, err := storageWordToAddress(rawMember)
	if err != nil {
		return "", err
	}
	if memberAddr == [20]byte{} {
		return "driveMember", nil
	}
	raws, errs := client.getBaseAccountValuesRaw(memberAddr, [][]byte{
		contract.OwnerLocation(),
		contract.MemberIndex(),
	})
	if errs[0] != nil {
		return "", errs[0]
	}
	if errs[1] != nil {
		return "", errs[1]
	}
	memberOwner, err := storageWordToAddress(raws[0])
	if err != nil {
		return "", err
	}
	memberCount := new(big.Int).SetBytes(raws[1])
	if memberOwner != [20]byte{} || memberCount.Sign() > 0 {
		return "drive", nil
	}
	return "driveMember", nil
}

func (client *Client) ResolveDiodeAccountType(addr Address) (string, error) {
	blockNumber, _ := client.LastValid()

	_, err := client.GetAccountValueRaw(blockNumber, addr, contract.MemberIndex())
	if err != nil {
		return "user", nil
	}
	raw, err := client.GetAccountValueRaw(blockNumber, addr, contract.MemberLocation(0))
	if err != nil {
		//error resolving members of the given address
		client.Log().Error("Read invalid Member record offset: %d %v (%v)", 0, err, string(raw))
		return "", err
	}
	var memberAddr util.Address
	copy(memberAddr[:], raw[12:])
	_, err = client.GetAccountValueRaw(blockNumber, memberAddr, contract.MemberIndex())
	if err != nil {
		return "driveMember", nil
	}
	return "drive", nil
}

// IsDeviceAllowlisted returns is given address allowlisted
func (client *Client) IsDeviceAllowlisted(fleetAddr Address, clientAddr Address) bool {
	if config.IsDefaultFleetAddr(fleetAddr) {
		return true
	}
	key := contract.DeviceAllowlistKey(clientAddr)
	num := client.GetAccountValueInt(0, fleetAddr, key)

	return num.Int64() == 1
}

// Closed returns whether client had closed
func (client *Client) Closed() bool {
	return client.closed.Load()
}

// Closing returns true if the client is closed or in the process of closing (flag set before Close callback runs).
// Used by ClientManager to avoid returning a client that is about to be closed.
func (client *Client) Closing() bool {
	return atomic.LoadUint32(&client.closing) == 1 || client.closed.Load()
}

// Close rpc client
func (client *Client) Close() {
	atomic.StoreUint32(&client.closing, 1)
	if client.clientMan != nil {
		client.clientMan.detachClient(client)
	}
	doCleanup := true
	timeout := client.callTimeout(func() {
		if client.closed.Load() {
			doCleanup = false
			return
		}
		client.closed.Store(true)
		// remove existing calls
		client.cm.RemoveCalls()
		if client.OnClose != nil {
			client.OnClose()
		}
		if client.s != nil {
			client.s.Close()
			client.s = nil
		}
	})
	if timeout == nil && !doCleanup {
		client.srv.Shutdown(0)
		return
	}
	// remove open ports (best-effort even if callTimeout failed)
	if client.pool != nil {
		client.pool.ClosePorts(client)
	}
	client.srv.Shutdown(0)
}

func (client *Client) Socket() (ssl *SSL) {
	client.callTimeout(func() {
		ssl = client.s
	})
	return
}

// warnHostFailureOnce logs a relay failure at Warn once per normalized host and kind.
func warnHostFailureOnce(host, kind, format string, logger *config.Logger, args ...interface{}) {
	if hostFailureAlreadyWarned(host, kind) {
		logger.Debug(format, args...)
		return
	}
	logger.Warn(format, args...)
}

func hostFailureWarnKey(host, kind string) (string, bool) {
	norm := normalizeHostPort(host)
	if norm == "" {
		norm = strings.TrimSpace(host)
	}
	if norm == "" {
		return "", false
	}
	return kind + "\x00" + norm, true
}

func hostFailureAlreadyWarned(host, kind string) bool {
	key, ok := hostFailureWarnKey(host, kind)
	if !ok {
		return false
	}
	_, loaded := hostFailureWarned.LoadOrStore(key, struct{}{})
	return loaded
}

func (client *Client) warnFailureOnce(kind, format string, args ...interface{}) {
	warnHostFailureOnce(client.host, kind, format, client.Log(), args...)
}

// Start process rpc inbound message and outbound message
func (client *Client) Start() {
	go func() {
		if err := client.doStart(); err != nil {
			if !client.closed.Load() {
				client.warnFailureOnce("connect", "Client connect failed: %v", err)
			}
			client.srv.Shutdown(0)
			return
		}
		if err := client.initialize(); err != nil {
			if !client.closed.Load() {
				if strings.Contains(err.Error(), "block header chain mismatch") {
					msg := "Startup chain check failed: relay returned non-contiguous block headers. This relay will be skipped; other relays can still validate the network."
					if atomic.CompareAndSwapUint32(&startupBlockMismatchWarned, 0, 1) {
						client.Log().Warn("%s", msg)
					} else {
						client.Log().Debug("%s", msg)
					}
				} else {
					client.warnFailureOnce("start", "Client start failed: %v", err)
				}
				client.Close()
			}
		}
	}()
}

func (client *Client) doStart() (err error) {
	s, dialDur, err := client.connectWithRetries()
	if err != nil {
		return err
	}
	return client.installConnection(s, dialDur)
}

// watchLatestBlock keep downloading the latest blockheaders and
// make sure the network is safe
func (client *Client) watchLatestBlock() {
	client.doWatchLatestBlock()
	client.srv.Cast(func() {
		time.AfterFunc(15*time.Second, func() { client.watchLatestBlock() })
	})
}

func (client *Client) doWatchLatestBlock() {
	if client.isRebuildingBlockquick() {
		return
	}
	var bq *blockquick.Window
	client.callTimeout(func() { bq = client.bq })
	if bq == nil {
		return
	}
	lastblock, _ := bq.Last()

	start := time.Now()
	blockPeak, err := client.GetBlockPeak()
	elapsed := time.Since(start)
	client.srv.Cast(func() { client.addLatencyMeasurement(elapsed) })

	if err != nil {
		client.Log().Error("Couldn't getblockpeak: %v", err)
		return
	}

	blockPeak -= confirmationSize
	if lastblock >= blockPeak {
		// Nothing to do
		return
	}

	for num := lastblock + 1; num <= blockPeak; num++ {
		blockHeader, err := client.GetBlockHeaderUnsafe(uint64(num))
		if err != nil {
			client.Log().Error("Couldn't download block header %v", err)
			return
		}
		err = bq.AddBlock(blockHeader, false)
		if err != nil {
			blockHash := blockHeader.Hash()
			hashStr := util.EncodeToString(blockHash[:])
			if client.shouldRebuildBlockquick(uint64(num), hashStr, err) {
				return
			}
			client.Log().Error("Couldn't add block %v %v: %v", num, hashStr, err)
			return
		}
	}

	client.storeLastValid()

}

func (client *Client) clearBlockquickWindow() error {
	return client.callTimeout(func() {
		client.bq = nil
		client.lastTicket = nil
	})
}

func (client *Client) forceResetBlockquickState() {
	if derr := resetLastValid(); derr != nil {
		client.Log().Error("Blockquick downgrade failed to reset stored window: %v", derr)
		return
	}
	if derr := client.clearBlockquickWindow(); derr != nil {
		client.Log().Error("Blockquick downgrade failed to clear memory window: %v", derr)
	}
}

func (client *Client) isRebuildingBlockquick() bool {
	return atomic.LoadUint32(&client.rebuildingBlockquick) == 1 ||
		(client.clientMan != nil && atomic.LoadUint32(&client.clientMan.rebuildingBlockquick) == 1)
}

func (client *Client) startBlockquickRebuild(reason string) {
	if client.clientMan != nil {
		client.clientMan.startGlobalBlockquickRebuild(client, reason)
		return
	}

	if reason == "" {
		reason = "blockquick window reset"
	}
	if !atomic.CompareAndSwapUint32(&client.rebuildingBlockquick, 0, 1) {
		client.Log().Debug("Blockquick rebuild already running (%s)", reason)
		return
	}

	go func() {
		defer atomic.StoreUint32(&client.rebuildingBlockquick, 0)

		if err := client.clearBlockquickWindow(); err != nil {
			client.Log().Error("Failed to clear blockquick window (%s): %v", reason, err)
			return
		}

		if err := client.ensureBlockquickWindow(); err != nil {
			client.Log().Error("Failed to rebuild blockquick window (%s): %v", reason, err)
			return
		}

		client.Log().Info("Blockquick window rebuilt (%s)", reason)
	}()
}

func (client *Client) shouldRebuildBlockquick(blockNum uint64, hash string, err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if !strings.Contains(msg, "don't know direct parent") && !strings.Contains(msg, "child number is wrong") {
		return false
	}

	reason := fmt.Sprintf("block %d/%s", blockNum, hash)
	client.Log().Warn("Detected inconsistent blockquick window at %s: %v", reason, err)
	client.startBlockquickRebuild(reason)
	return true
}

func (client *Client) tryDowngradeBlockquick(err error) bool {
	if !strings.Contains(err.Error(), blockquickValidationError) {
		client.bqFailures = 0
		return false
	}

	if !client.config.BlockquickDowngrade {
		client.bqFailures = 0
		return true
	}

	client.bqFailures++
	if client.bqFailures < blockquickDowngradeThreshold {
		return true
	}

	client.bqFailures = 0
	client.Log().Warn("Reset blockquick window after %d consecutive validation failures", blockquickDowngradeThreshold)

	if client.clientMan != nil {
		client.clientMan.resetBlockquickState(fmt.Sprintf("downgrade triggered by %s", client.host))
	} else {
		client.forceResetBlockquickState()
	}

	return true
}

// rebuildBlockquickWindow performs a bounded rebuild pass without invoking
// tryDowngradeBlockquick, preventing infinite loops or wiping healthy sibling
// windows during a global rebuild.
func (client *Client) rebuildBlockquickWindow(allowResetStored bool) error {
	mismatchRetried := false
	for {
		err := client.validateNetworkWithOptions(allowResetStored)
		if err == nil {
			client.bqFailures = 0
			return nil
		}

		if allowResetStored && strings.Contains(err.Error(), "sent reference block does not match") && !mismatchRetried {
			mismatchRetried = true
			continue
		}

		return err
	}
}

func (client *Client) ensureBlockquickWindow() error {
	mismatchRetried := false
	for {
		err := client.validateNetwork()
		if err == nil {
			client.bqFailures = 0
			return nil
		}

		msg := err.Error()

		if strings.Contains(msg, "sent reference block does not match") && !mismatchRetried {
			mismatchRetried = true
			continue
		}

		if client.tryDowngradeBlockquick(err) {
			continue
		}

		return err
	}
}

func (client *Client) initialize() (err error) {
	if err = client.ensureBlockquickWindow(); err != nil {
		return err
	}

	client.serverID, err = client.s.GetServerID()
	if err != nil {
		err = fmt.Errorf("failed to get server id: %v", err)
		return
	}
	err = client.greet()
	if err != nil {
		return fmt.Errorf("failed to greet the server: %v", err)
	}
	if client.onConnect != nil {
		client.onConnect(client.serverID)
		go client.watchLatestBlock()
	}
	return
}
