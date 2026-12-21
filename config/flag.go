// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/diodechain/diode_client/util"
	"gopkg.in/yaml.v2"
)

const (
	PublicPublishedMode = 1 << iota
	ProtectedPublishedMode
	PrivatePublishedMode
	LogToConsole = 1 << iota
	LogToFile
	TCPProtocol = 1 << iota
	UDPProtocol
	TLSProtocol
	AnyProtocol
)

const (
	// DiodeChainID is the Diode L1 chain id (ticket v1).
	DiodeChainID = 15
	// BaseChainID is the Base chain id (ticket v2).
	BaseChainID = 8453
	// MoonbeamChainID is the retired Moonbeam chain id. TicketChainID maps it to Base.
	MoonbeamChainID = 1284
	// DefaultChainID is Base; used for ticket v2 when chain_id is unset.
	DefaultChainID = BaseChainID
)

var (
	AppConfig *Config
	NullAddr  util.Address = [20]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	// DiodeL1DefaultFleetAddr is the legacy Diode L1 DevFleetContract address.
	DiodeL1DefaultFleetAddr Address = [20]byte{0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	// MoonbeamDefaultFleetAddr is the retired Moonbeam DevFleetContract proxy address.
	MoonbeamDefaultFleetAddr Address = [20]byte{0x8a, 0xfe, 0x08, 0xd3, 0x33, 0xf7, 0x85, 0xc8, 0x18, 0x19, 0x9a, 0x5b, 0xdc, 0x7a, 0x52, 0xac, 0x6f, 0xfc, 0x49, 0x2a}
	// BaseDefaultFleetAddr is the Base DevFleetContract proxy address.
	BaseDefaultFleetAddr Address = [20]byte{0x5c, 0x6e, 0xd8, 0x19, 0x88, 0x6b, 0x77, 0x01, 0x7b, 0xaa, 0xf8, 0x1e, 0xf0, 0xe7, 0xab, 0xea, 0xcb, 0x17, 0xbd, 0x1d}
	// DefaultFleetAddr defaults to Base DevFleetContract for ticket v2 on Base.
	DefaultFleetAddr           Address = BaseDefaultFleetAddr
	errConfigNotLoadedFromFile         = fmt.Errorf("config wasn't loaded from file")
)

// Address represents an Ethereum address
type Address = util.Address

// Config for diode-go-client
type Config struct {
	DBPath              string        `yaml:"dbpath,omitempty" json:"dbpath,omitempty"`
	Debug               bool          `yaml:"debug,omitempty" json:"debug,omitempty"`
	EdgeE2ETimeout      time.Duration `yaml:"e2etimeout,omitempty" json:"e2etimeout,omitempty"`
	EnableUpdate        bool          `yaml:"update,omitempty" json:"update,omitempty"`
	EnableMetrics       bool          `yaml:"metrics,omitempty" json:"metrics,omitempty"`
	EnableTray          bool          `yaml:"tray,omitempty" json:"tray,omitempty"`
	BlockquickDowngrade bool          `yaml:"bqdowngrade,omitempty" json:"bqdowngrade,omitempty"`
	RemoteRPCAddrs      StringValues  `yaml:"diodeaddrs,omitempty" json:"diodeaddrs,omitempty"`
	RemoteRPCTimeout    time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	RetryTimes          int           `yaml:"retrytimes,omitempty" json:"retrytimes,omitempty"`
	RetryWait           time.Duration `yaml:"retrywait,omitempty" json:"retrywait,omitempty"`
	RlimitNofile        int           `yaml:"rlimit_nofile,omitempty" json:"rlimit_nofile,omitempty"`
	LogFilePath         string        `yaml:"logfilepath,omitempty" json:"logfilepath,omitempty"`
	LogStats            time.Duration `yaml:"logstats,omitempty" json:"logstats,omitempty"` // 0 = off; yaml e.g. 10s, 1m
	LogTarget           string        `yaml:"logtarget,omitempty" json:"logtarget,omitempty"`
	SBlockdomains       StringValues  `yaml:"blockdomains,omitempty" json:"blockdomains,omitempty"`
	SBlocklists         StringValues  `yaml:"blocklists,omitempty" json:"blocklists,omitempty"`
	SAllowlists         StringValues  `yaml:"allowlists,omitempty" json:"allowlists,omitempty"`
	SBinds              StringValues  `yaml:"bind,omitempty" json:"bind,omitempty"`
	CPUProfile          string        `yaml:"cpuprofile,omitempty" json:"-"`
	// CPUProfileRate          int              `yaml:"cpuprofilerate,omitempty" json:"-"`
	MEMProfile            string  `yaml:"memprofile,omitempty"`
	PProfPort             int     `yaml:"pprofport,omitempty"`
	BlockProfile          string  `yaml:"blockprofile,omitempty" json:"-"`
	BlockProfileRate      int     `yaml:"blockprofilerate,omitempty" json:"-"`
	MutexProfile          string  `yaml:"mutexprofile,omitempty" json:"-"`
	MutexProfileRate      int     `yaml:"mutexprofilerate,omitempty" json:"-"`
	Command               string  `yaml:"-" json:"-"`
	FleetAddr             Address `yaml:"-" json:"-"`
	ChainID               uint64  `yaml:"chain_id,omitempty" json:"chain_id,omitempty"`
	ClientAddr            Address `yaml:"-" json:"-"`
	ClientName            string  `yaml:"-" json:"-"`
	RegistryAddr          Address `yaml:"-" json:"-"`
	ProxyServerHost       string  `yaml:"httpd_host,omitempty" json:"httpd_host,omitempty"`
	ProxyServerPort       int     `yaml:"httpd_port,omitempty" json:"httpd_port,omitempty"`
	SProxyServerHost      string  `yaml:"httpsd_host,omitempty" json:"httpsd_host,omitempty"`
	SProxyServerPort      int     `yaml:"httpsd_port,omitempty" json:"httpsd_port,omitempty"`
	SProxyServerPorts     string  `yaml:"additional_ports,omitempty" json:"additional_ports,omitempty"`
	SProxyServerCertPath  string  `yaml:"certpath,omitempty" json:"certpath,omitempty"`
	SProxyServerPrivPath  string  `yaml:"privpath,omitempty" json:"privpath,omitempty"`
	AllowRedirectToSProxy bool    `yaml:"allow_redirect,omitempty" json:"allow_redirect,omitempty"`
	APIServerAddr         string  `yaml:"apiaddr,omitempty" json:"apiaddr,omitempty"`
	EnableAPIServer       bool    `yaml:"api,omitempty" json:"api,omitempty"`
	EnableProxyServer     bool    `yaml:"gateway,omitempty" json:"gateway,omitempty"`
	EnableSProxyServer    bool    `yaml:"secure,omitempty" json:"secure,omitempty"`
	// EnableSocksServer: shared local SOCKS on SocksServerAddr() (default 127.0.0.1:1080).
	// Unrelated to per-instance rpc.Config.EnableSocks used by diode ssh (ephemeral port).
	EnableSocksServer       bool             `yaml:"socksd,omitempty" json:"socksd,omitempty"`
	SocksServerHost         string           `yaml:"socksd_host,omitempty" json:"socksd_host,omitempty"`
	SocksServerPort         int              `yaml:"socksd_port,omitempty" json:"socksd_port,omitempty"`
	SocksFallback           string           `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	ConfigUnsafe            bool             `yaml:"-" json:"-"`
	ConfigFullValues        bool             `yaml:"-" json:"-"`
	ConfigList              bool             `yaml:"-" json:"-"`
	ConfigDelete            StringValues     `yaml:"-" json:"-"`
	ConfigSet               StringValues     `yaml:"-" json:"-"`
	PublishedPorts          map[int]*Port    `yaml:"-" json:"-"`
	PublicPublishedPorts    StringValues     `yaml:"published_public_ports,omitempty" json:"-"`
	ProtectedPublishedPorts StringValues     `yaml:"published_protected_ports,omitempty" json:"-"`
	PrivatePublishedPorts   StringValues     `yaml:"published_private_ports,omitempty" json:"-"`
	SSHPublishedServices    StringValues     `yaml:"ssh_services,omitempty" json:"-"`
	blocklists              map[Address]bool `yaml:"-" json:"-"`
	ResolveCacheTime        time.Duration    `yaml:"resolvecachetime,omitempty" json:"resolvecachetime,omitempty"` // BNS cache time
	BnsCacheTime            time.Duration    `yaml:"bnscachetime,omitempty" json:"bnscachetime,omitempty"`         // BNS cache time
	Allowlists              map[Address]bool `yaml:"-" json:"-"`
	LogMode                 int              `yaml:"-" json:"-"`
	LogDateTime             bool             `yaml:"logdatetime,omitempty" json:"logdatetime,omitempty"`
	Logger                  *Logger          `yaml:"-" json:"-"`
	LogTargetTo             string           `yaml:"-" json:"-"` // parsed device (BNS or hex) for implicit bind
	LogTargetPort           int              `yaml:"-" json:"-"`
	LogTargetRemote         interface{}      `yaml:"-" json:"-"` // zapcore.WriteSyncer; set before ReloadLogger
	ConfigFilePath          string           `yaml:"-" json:"-"`
	Binds                   []Bind           `yaml:"-" json:"-"`
	BNSForce                bool             `yaml:"-" json:"-"`
	BNSRegister             string           `yaml:"-" json:"-"`
	BNSUnregister           string           `yaml:"-" json:"-"`
	BNSTransfer             string           `yaml:"-" json:"-"`
	BNSLookup               string           `yaml:"-" json:"-"`
	BNSAccount              string           `yaml:"-" json:"-"`
	BNSSetProperty          string           `yaml:"-" json:"-"`
	BNSGetProperty          string           `yaml:"-" json:"-"`
	BNSDeleteProperty       string           `yaml:"-" json:"-"`
	Experimental            bool             `yaml:"-" json:"-"`
	LoadFromFile            bool             `yaml:"-" json:"-"`
	QueryAddress            string           `yaml:"-" json:"-"`
	MaxPortsPerDevice       int              `yaml:"-" json:"-"`
}

// LoadConfigFromFile returns bytes data of config
func LoadConfigFromFile(filePath string) (configBytes []byte, err error) {
	var f *os.File
	f, err = os.OpenFile(filePath, os.O_RDONLY, 0400)
	if err != nil {
		return
	}
	defer func(f *os.File) {
		f.Close()
	}(f)
	var fs os.FileInfo
	fs, err = f.Stat()
	if err != nil {
		return
	}
	var n int
	configBytes = make([]byte, fs.Size())
	n, err = f.Read(configBytes)
	if err != nil {
		return
	}
	if n != int(fs.Size()) {
		err = fmt.Errorf("readed file size not equal")
		return
	}
	return
}

// SaveToFile store yaml config to ConfigFilePath
func (cfg *Config) SaveToFile() (err error) {
	if !cfg.LoadFromFile {
		err = errConfigNotLoadedFromFile
		return
	}
	var out []byte
	var f *os.File
	out, err = yaml.Marshal(cfg)
	if err != nil {
		return
	}
	f, err = os.OpenFile(cfg.ConfigFilePath, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return
	}
	// this will break comment option in config file
	_, err = f.Write(out)
	if err != nil {
		return
	}
	return
}

// SocksServerAddr returns address that socks proxy listen to
func (cfg *Config) SocksServerAddr() string {
	return fmt.Sprintf("%s:%d", cfg.SocksServerHost, cfg.SocksServerPort)
}

// ProxyServerAddr returns address that http proxy server listen to
func (cfg *Config) ProxyServerAddr() string {
	return fmt.Sprintf("%s:%d", cfg.ProxyServerHost, cfg.ProxyServerPort)
}

// SProxyServerAddr returns address that https proxy server listen to
func (cfg *Config) SProxyServerAddr() string {
	return cfg.SProxyServerAddrForPort(cfg.SProxyServerPort)
}

// SProxyServerAddrForPort returns address that https proxy server listen to
func (cfg *Config) SProxyServerAddrForPort(port int) string {
	return fmt.Sprintf("%s:%d", cfg.SProxyServerHost, port)
}

// SProxyAdditionalPorts returns the additional port numbers
func (cfg *Config) SProxyAdditionalPorts() []int {
	var ports []int
	items := strings.Split(cfg.SProxyServerPorts, ",")
	for _, frag := range items {
		ranges := strings.Split(frag, "..")
		if len(ranges) == 2 {
			start, err1 := strconv.Atoi(ranges[0])
			end, err2 := strconv.Atoi(ranges[1])
			if err1 == nil && err2 == nil {
				for i := start; i <= end; i++ {
					ports = append(ports, i)
				}
			}
		} else {
			portInt, err := strconv.Atoi(ranges[0])
			if err == nil {
				ports = append(ports, portInt)
			}
		}
	}
	return ports
}

func (cfg *Config) Blocklists() map[Address]bool {
	if cfg.blocklists == nil {
		cfg.blocklists = make(map[util.Address]bool)
		for _, v := range cfg.SBlocklists {
			addr, err := util.DecodeAddress(v)
			if err == nil {
				cfg.blocklists[addr] = true
			} else {
				cfg.PrintError("Invalid address in blocklist", err)
			}
		}
	}
	return cfg.blocklists
}

// CloneBlocklists returns a copy of the decoded blocklist map.
func (cfg *Config) CloneBlocklists() map[Address]bool {
	blocklists := cfg.Blocklists()
	if len(blocklists) == 0 {
		return nil
	}
	out := make(map[Address]bool, len(blocklists))
	for addr, blocked := range blocklists {
		out[addr] = blocked
	}
	return out
}

// SetBlocklists replaces the decoded blocklist map with a copy.
func (cfg *Config) SetBlocklists(blocklists map[Address]bool) {
	if len(blocklists) == 0 {
		cfg.blocklists = nil
		return
	}
	cfg.blocklists = make(map[util.Address]bool, len(blocklists))
	for addr, blocked := range blocklists {
		cfg.blocklists[addr] = blocked
	}
}

func (cfg *Config) PrintLabel(label string, value string) {
	msg := fmt.Sprintf("%-20s : %-42s", label, value)
	msg = strings.Replace(msg, "%", "%%", -1)
	cfg.Logger.Info("%s", msg)
}

func (cfg *Config) PrintError(msg string, err error) {
	if err != nil {
		cfg.Logger.Error(fmt.Sprintf("%s: %s", msg, err.Error()))
	} else {
		cfg.Logger.Error(fmt.Sprintf("%s: <null>", msg))
	}
}

func (cfg *Config) PrintInfo(msg string) {
	cfg.Logger.Info("%s", msg)
}

// Bind struct for port forwarding
type Bind struct {
	To        string
	ToPort    int
	LocalPort int
	Protocol  int
}

// Port struct for listening port
type Port struct {
	SrcHost              string
	Src                  int
	To                   int
	Mode                 int
	Protocol             int
	Allowlist            map[Address]bool
	BnsAllowlist         map[string]bool
	DriveAllowList       map[Address]bool
	DriveMemberAllowList map[Address]bool
	SSHEnabled           bool
	SSHLocalUser         string
}

// ModeIdentifier returns a mode code of the human readable version
func ModeIdentifier(mode string) int {
	if mode == "private" {
		return PrivatePublishedMode
	}
	if mode == "public" {
		return PublicPublishedMode
	}
	if mode == "protected" {
		return ProtectedPublishedMode
	}
	return 0
}

// ModeName returns the human readable version of a mode code
func ModeName(mode int) string {
	if mode == PrivatePublishedMode {
		return "private"
	}
	if mode == PublicPublishedMode {
		return "public"
	}
	if mode == ProtectedPublishedMode {
		return "protected"
	}
	return "?"
}

// ProtocolIdentifier returns a protocol code of the human readable version
func ProtocolIdentifier(protocol string) int {
	if protocol == "any" {
		return AnyProtocol
	}
	if protocol == "udp" {
		return UDPProtocol
	}
	if protocol == "tcp" {
		return TCPProtocol
	}
	if protocol == "tls" {
		return TLSProtocol
	}
	return 0
}

// ProtocolName returns the human readable version of a protocol code
func ProtocolName(protocol int) string {
	if protocol == AnyProtocol {
		return "any"
	}
	if protocol == UDPProtocol {
		return "udp"
	}
	if protocol == TCPProtocol {
		return "tcp"
	}
	if protocol == TLSProtocol {
		return "tls"
	}
	return "?"
}

// GetMaxPortsPerDevice returns the configured maximum ports per device
// Returns 0 for unlimited, or the configured value
func (cfg *Config) GetMaxPortsPerDevice() int {
	return cfg.MaxPortsPerDevice
}

// TicketChainID returns the configured chain id for tickets, defaulting to Base.
// A stored Moonbeam chain id resolves to Base because that chain has shut down.
func (cfg *Config) TicketChainID() uint64 {
	if cfg == nil || cfg.ChainID == 0 || cfg.ChainID == MoonbeamChainID {
		return DefaultChainID
	}
	return cfg.ChainID
}

// TicketFleetAddr returns the effective fleet contract address for the active ticket chain.
// Legacy default fleet addresses from retired Moonbeam or Diode L1 are remapped to Base's
// DevFleetContract when signing Base tickets; custom fleet addresses are preserved.
func (cfg *Config) TicketFleetAddr() Address {
	if cfg == nil {
		return DefaultFleetAddr
	}
	fleet := cfg.FleetAddr
	switch cfg.TicketChainID() {
	case BaseChainID:
		if fleet == NullAddr || fleet == DiodeL1DefaultFleetAddr || fleet == MoonbeamDefaultFleetAddr {
			return BaseDefaultFleetAddr
		}
	case DiodeChainID:
		if fleet == NullAddr || fleet == BaseDefaultFleetAddr || fleet == MoonbeamDefaultFleetAddr {
			return DiodeL1DefaultFleetAddr
		}
	default:
		if fleet == NullAddr {
			return DefaultFleetAddr
		}
	}
	return fleet
}

// IsDefaultFleetAddr reports whether addr is one of the known open DevFleet defaults
// (Base, legacy Diode L1, or retired Moonbeam).
func IsDefaultFleetAddr(addr Address) bool {
	return addr == BaseDefaultFleetAddr || addr == DiodeL1DefaultFleetAddr || addr == MoonbeamDefaultFleetAddr
}

// UsesTicketV1 reports whether tickets should use the legacy Diode L1 (v1) format.
func (cfg *Config) UsesTicketV1() bool {
	return cfg.TicketChainID() == DiodeChainID
}

type StringValues []string

func (svs *StringValues) String() string {
	return strings.Join(([]string)(*svs), ", ")
}

func (svs *StringValues) Set(value string) error {
	*svs = append(*svs, value)
	return nil
}
