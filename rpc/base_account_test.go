// Diode Network Client
// Copyright 2026 Diode
// Licensed under the Diode License, Version 1.1
package rpc

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/contract"
	"github.com/diodechain/diode_client/util"
	"github.com/dominicletz/genserver"
)

func newBaseAccountTestClient(t *testing.T, hook func(method string, args ...interface{}) (interface{}, error)) *Client {
	t.Helper()
	cfg := &config.Config{}
	logger, err := config.NewLogger(cfg)
	if err != nil {
		t.Fatalf("NewLogger() returned error: %v", err)
	}
	cfg.Logger = &logger
	srv := genserver.New("ClientTest")
	t.Cleanup(func() {
		srv.Shutdown(0)
		_ = logger.Close()
	})
	return &Client{
		config:          cfg,
		srv:             srv,
		callContextHook: hook,
	}
}

func storageWordFromAddress(addr Address) []byte {
	return util.PaddingBytesPrefix(addr[:], 0, 32)
}

func storageWordFromUint64(v uint64) []byte {
	return util.PaddingBytesPrefix(new(big.Int).SetUint64(v).Bytes(), 0, 32)
}

func TestStorageWordToAddress(t *testing.T) {
	fullAddr := Address{
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
		0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05,
	}
	var oneByteAddr Address
	oneByteAddr[19] = 0x42
	var nineteenByteAddr Address
	copy(nineteenByteAddr[1:], bytes.Repeat([]byte{0x7a}, 19))

	tests := []struct {
		name    string
		raw     []byte
		want    Address
		wantErr bool
	}{
		{name: "nil", raw: nil, want: Address{}},
		{name: "empty", raw: []byte{}, want: Address{}},
		{name: "one byte", raw: []byte{0x42}, want: oneByteAddr},
		{name: "nineteen bytes", raw: bytes.Repeat([]byte{0x7a}, 19), want: nineteenByteAddr},
		{name: "twenty bytes", raw: fullAddr[:], want: fullAddr},
		{name: "thirty two bytes", raw: storageWordFromAddress(fullAddr), want: fullAddr},
		{name: "thirty three bytes", raw: make([]byte, 33), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := storageWordToAddress(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("storageWordToAddress(%x) err = %v, wantErr = %v", tt.raw, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("storageWordToAddress(%x) = %x, want %x", tt.raw, got, tt.want)
			}
		})
	}
}

func TestGetBaseAccountValueRawUnexpectedType(t *testing.T) {
	client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
		return "not-bytes", nil
	})

	val, err := client.GetBaseAccountValueRaw(Address{1}, []byte{1})
	if err == nil {
		t.Fatalf("expected error for unexpected type, got val=%v err=nil", val)
	}
	if val != nil {
		t.Fatalf("expected nil value on error, got %x", val)
	}
}

func TestGetBaseAccountValueAddressShortAndOverlong(t *testing.T) {
	addr := Address{0xde, 0xad, 0xbe, 0xef}
	var shortWant Address
	shortWant[19] = 0x09

	tests := []struct {
		name string
		raw  []byte
		want Address
	}{
		{name: "empty", raw: []byte{}, want: Address{}},
		{name: "short", raw: []byte{0x09}, want: shortWant},
		{name: "thirty two bytes", raw: storageWordFromAddress(addr), want: addr},
		{name: "overlong", raw: bytes.Repeat([]byte{0xff}, 33), want: Address{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
				return tt.raw, nil
			})
			if got := client.GetBaseAccountValueAddress(Address{1}, []byte{1}); got != tt.want {
				t.Fatalf("GetBaseAccountValueAddress() = %x, want %x", got, tt.want)
			}
		})
	}
}

func TestResolveBaseBNSDecoding(t *testing.T) {
	t.Run("empty fallback returns errEmptyBNSresult without panic", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			return []byte{}, nil
		})
		_, err := client.ResolveBaseBNS("alpha")
		if !errors.Is(err, errEmptyBNSresult) {
			t.Fatalf("ResolveBaseBNS() err = %v, want %v", err, errEmptyBNSresult)
		}
	})

	t.Run("short non-zero fallback decodes", func(t *testing.T) {
		name := "alpha"
		arrayKey := util.PaddingBytesPrefix(contract.BNSDestinationArrayLocation(name), 0, 32)
		entryKey := util.PaddingBytesPrefix(contract.BNSEntryLocation(name), 0, 32)
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, arrayKey) {
				return []byte{}, nil
			}
			if bytes.Equal(key, entryKey) {
				return []byte{0x12, 0x34}, nil
			}
			return nil, errors.New("unexpected key")
		})
		addrs, err := client.ResolveBaseBNS(name)
		if err != nil {
			t.Fatalf("ResolveBaseBNS() returned error: %v", err)
		}
		var want Address
		want[18] = 0x12
		want[19] = 0x34
		if len(addrs) != 1 || addrs[0] != want {
			t.Fatalf("ResolveBaseBNS() = %v, want [%x]", addrs, want)
		}
	})

	t.Run("overlong fallback returns error", func(t *testing.T) {
		name := "alpha"
		arrayKey := util.PaddingBytesPrefix(contract.BNSDestinationArrayLocation(name), 0, 32)
		entryKey := util.PaddingBytesPrefix(contract.BNSEntryLocation(name), 0, 32)
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, arrayKey) {
				return []byte{}, nil
			}
			if bytes.Equal(key, entryKey) {
				return make([]byte, 33), nil
			}
			return nil, errors.New("unexpected key")
		})
		if _, err := client.ResolveBaseBNS(name); err == nil {
			t.Fatal("expected error for overlong fallback entry")
		}
	})

	t.Run("array skips malformed words and decodes valid elements", func(t *testing.T) {
		name := "alpha"
		arrayKey := util.PaddingBytesPrefix(contract.BNSDestinationArrayLocation(name), 0, 32)
		elem0Key := util.PaddingBytesPrefix(contract.BNSDestinationArrayElementLocation(name, 0), 0, 32)
		elem1Key := util.PaddingBytesPrefix(contract.BNSDestinationArrayElementLocation(name, 1), 0, 32)
		want := Address{0xaa, 0xbb}

		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			switch {
			case bytes.Equal(key, arrayKey):
				return storageWordFromUint64(2), nil
			case bytes.Equal(key, elem0Key):
				return make([]byte, 33), nil
			case bytes.Equal(key, elem1Key):
				return storageWordFromAddress(want), nil
			default:
				return nil, errors.New("unexpected key")
			}
		})

		addrs, err := client.ResolveBaseBNS(name)
		if err != nil {
			t.Fatalf("ResolveBaseBNS() returned error: %v", err)
		}
		if len(addrs) != 1 || addrs[0] != want {
			t.Fatalf("ResolveBaseBNS() = %v, want [%x]", addrs, want)
		}
	})

	t.Run("huge uint256 array length does not panic or OOM", func(t *testing.T) {
		name := "alpha"
		arrayKey := util.PaddingBytesPrefix(contract.BNSDestinationArrayLocation(name), 0, 32)
		entryKey := util.PaddingBytesPrefix(contract.BNSEntryLocation(name), 0, 32)
		huge := bytes.Repeat([]byte{0xff}, 32)

		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, arrayKey) {
				return huge, nil
			}
			if bytes.Equal(key, entryKey) {
				return []byte{}, nil
			}
			return nil, errors.New("unexpected key")
		})

		_, err := client.ResolveBaseBNS(name)
		if !errors.Is(err, errEmptyBNSresult) {
			t.Fatalf("ResolveBaseBNS() err = %v, want %v", err, errEmptyBNSresult)
		}
	})
}

func TestResolveBaseMembers(t *testing.T) {
	target := Address{0x01}
	ownerKey := util.PaddingBytesPrefix(contract.OwnerLocation(), 0, 32)
	indexKey := util.PaddingBytesPrefix(contract.MemberIndex(), 0, 32)
	mem0Key := util.PaddingBytesPrefix(contract.MemberLocation(0), 0, 32)
	mem1Key := util.PaddingBytesPrefix(contract.MemberLocation(1), 0, 32)

	t.Run("rpc error on owner propagates", func(t *testing.T) {
		rpcErr := errors.New("relay down")
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, ownerKey) {
				return nil, rpcErr
			}
			return []byte{}, nil
		})
		if _, err := client.ResolveBaseMembers(target); !errors.Is(err, rpcErr) {
			t.Fatalf("ResolveBaseMembers() err = %v, want %v", err, rpcErr)
		}
	})

	t.Run("rpc error on member index propagates", func(t *testing.T) {
		rpcErr := errors.New("relay down")
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, indexKey) {
				return nil, rpcErr
			}
			return []byte{}, nil
		})
		if _, err := client.ResolveBaseMembers(target); !errors.Is(err, rpcErr) {
			t.Fatalf("ResolveBaseMembers() err = %v, want %v", err, rpcErr)
		}
	})

	t.Run("empty slots return empty slice without panic", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			return []byte{}, nil
		})
		addrs, err := client.ResolveBaseMembers(target)
		if err != nil {
			t.Fatalf("ResolveBaseMembers() returned error: %v", err)
		}
		if len(addrs) != 0 {
			t.Fatalf("ResolveBaseMembers() = %v, want empty", addrs)
		}
	})

	t.Run("owner and members decode and deduplicate owner", func(t *testing.T) {
		owner := Address{0x10}
		member1 := Address{0x20}
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			switch {
			case bytes.Equal(key, ownerKey):
				return storageWordFromAddress(owner), nil
			case bytes.Equal(key, indexKey):
				return storageWordFromUint64(2), nil
			case bytes.Equal(key, mem0Key):
				return storageWordFromAddress(owner), nil
			case bytes.Equal(key, mem1Key):
				return storageWordFromAddress(member1), nil
			default:
				return nil, errors.New("unexpected key")
			}
		})
		addrs, err := client.ResolveBaseMembers(target)
		if err != nil {
			t.Fatalf("ResolveBaseMembers() returned error: %v", err)
		}
		if len(addrs) != 2 || addrs[0] != owner || addrs[1] != member1 {
			t.Fatalf("ResolveBaseMembers() = %v, want [%x, %x]", addrs, owner, member1)
		}
	})

	t.Run("member count above 128 or uint64 clamped to zero", func(t *testing.T) {
		for _, rawCount := range [][]byte{
			storageWordFromUint64(129),
			bytes.Repeat([]byte{0xff}, 32),
		} {
			client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
				key := args[2].([]byte)
				if bytes.Equal(key, indexKey) {
					return rawCount, nil
				}
				return []byte{}, nil
			})
			addrs, err := client.ResolveBaseMembers(target)
			if err != nil {
				t.Fatalf("ResolveBaseMembers() returned error: %v", err)
			}
			if len(addrs) != 0 {
				t.Fatalf("ResolveBaseMembers() = %v, want empty", addrs)
			}
		}
	})
}

func TestResolveBaseAccountType(t *testing.T) {
	target := Address{0x01}
	owner := Address{0x02}
	member0 := Address{0x03}
	member0Owner := Address{0x04}

	ownerKey := util.PaddingBytesPrefix(contract.OwnerLocation(), 0, 32)
	indexKey := util.PaddingBytesPrefix(contract.MemberIndex(), 0, 32)
	mem0Key := util.PaddingBytesPrefix(contract.MemberLocation(0), 0, 32)

	t.Run("EOA zero owner returns user", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			return []byte{}, nil
		})
		typ, err := client.ResolveBaseAccountType(target)
		if err != nil || typ != "user" {
			t.Fatalf("ResolveBaseAccountType() = %q, %v; want %q, nil", typ, err, "user")
		}
	})

	t.Run("contract with owner and empty member0 returns driveMember", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			switch {
			case bytes.Equal(key, ownerKey):
				return storageWordFromAddress(owner), nil
			case bytes.Equal(key, mem0Key):
				return []byte{}, nil
			default:
				return nil, errors.New("unexpected key")
			}
		})
		typ, err := client.ResolveBaseAccountType(target)
		if err != nil || typ != "driveMember" {
			t.Fatalf("ResolveBaseAccountType() = %q, %v; want %q, nil", typ, err, "driveMember")
		}
	})

	t.Run("contract with owner and EOA member0 returns driveMember", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			account := args[1].([]byte)
			key := args[2].([]byte)
			if bytes.Equal(account, target[:]) {
				switch {
				case bytes.Equal(key, ownerKey):
					return storageWordFromAddress(owner), nil
				case bytes.Equal(key, mem0Key):
					return storageWordFromAddress(member0), nil
				}
			}
			if bytes.Equal(account, member0[:]) {
				return []byte{}, nil
			}
			return nil, errors.New("unexpected lookup")
		})
		typ, err := client.ResolveBaseAccountType(target)
		if err != nil || typ != "driveMember" {
			t.Fatalf("ResolveBaseAccountType() = %q, %v; want %q, nil", typ, err, "driveMember")
		}
	})

	t.Run("contract with owner and contract member0 via owner returns drive", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			account := args[1].([]byte)
			key := args[2].([]byte)
			if bytes.Equal(account, target[:]) {
				switch {
				case bytes.Equal(key, ownerKey):
					return storageWordFromAddress(owner), nil
				case bytes.Equal(key, mem0Key):
					return storageWordFromAddress(member0), nil
				}
			}
			if bytes.Equal(account, member0[:]) {
				switch {
				case bytes.Equal(key, ownerKey):
					return storageWordFromAddress(member0Owner), nil
				case bytes.Equal(key, indexKey):
					return []byte{}, nil
				}
			}
			return nil, errors.New("unexpected lookup")
		})
		typ, err := client.ResolveBaseAccountType(target)
		if err != nil || typ != "drive" {
			t.Fatalf("ResolveBaseAccountType() = %q, %v; want %q, nil", typ, err, "drive")
		}
	})

	t.Run("contract with owner and contract member0 via member index returns drive", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			account := args[1].([]byte)
			key := args[2].([]byte)
			if bytes.Equal(account, target[:]) {
				switch {
				case bytes.Equal(key, ownerKey):
					return storageWordFromAddress(owner), nil
				case bytes.Equal(key, mem0Key):
					return storageWordFromAddress(member0), nil
				}
			}
			if bytes.Equal(account, member0[:]) {
				switch {
				case bytes.Equal(key, ownerKey):
					return []byte{}, nil
				case bytes.Equal(key, indexKey):
					return storageWordFromUint64(1), nil
				}
			}
			return nil, errors.New("unexpected lookup")
		})
		typ, err := client.ResolveBaseAccountType(target)
		if err != nil || typ != "drive" {
			t.Fatalf("ResolveBaseAccountType() = %q, %v; want %q, nil", typ, err, "drive")
		}
	})

	t.Run("rpc errors are propagated not swallowed", func(t *testing.T) {
		rpcErr := errors.New("base rpc failed")

		c1 := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			return nil, rpcErr
		})
		if typ, err := c1.ResolveBaseAccountType(target); !errors.Is(err, rpcErr) || typ != "" {
			t.Fatalf("owner error: got %q, %v; want \"\", %v", typ, err, rpcErr)
		}

		c2 := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			key := args[2].([]byte)
			if bytes.Equal(key, ownerKey) {
				return storageWordFromAddress(owner), nil
			}
			return nil, rpcErr
		})
		if typ, err := c2.ResolveBaseAccountType(target); !errors.Is(err, rpcErr) || typ != "" {
			t.Fatalf("member0 error: got %q, %v; want \"\", %v", typ, err, rpcErr)
		}

		c3 := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			account := args[1].([]byte)
			key := args[2].([]byte)
			if bytes.Equal(account, target[:]) {
				if bytes.Equal(key, ownerKey) {
					return storageWordFromAddress(owner), nil
				}
				if bytes.Equal(key, mem0Key) {
					return storageWordFromAddress(member0), nil
				}
			}
			return nil, rpcErr
		})
		if typ, err := c3.ResolveBaseAccountType(target); !errors.Is(err, rpcErr) || typ != "" {
			t.Fatalf("member0 inspection error: got %q, %v; want \"\", %v", typ, err, rpcErr)
		}
	})
}

func TestResolveBNSOwner(t *testing.T) {
	wantOwner := Address{0xca, 0xfe, 0xba, 0xbe}
	wantKey := util.PaddingBytesPrefix(contract.BNSOwnerLocation("alpha"), 0, 32)

	for _, suffix := range []string{".base", ".glmr"} {
		t.Run("suffix "+suffix+" queries BaseBNSAddr", func(t *testing.T) {
			var calls []string
			client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
				calls = append(calls, method)
				if method != "base:getaccountvalue" {
					t.Fatalf("unexpected method %q", method)
				}
				if account := args[1].([]byte); !bytes.Equal(account, contract.BaseBNSAddr[:]) {
					t.Fatalf("account = %x, want BaseBNSAddr %x", account, contract.BaseBNSAddr)
				}
				if key := args[2].([]byte); !bytes.Equal(key, wantKey) {
					t.Fatalf("key = %x, want %x", key, wantKey)
				}
				return storageWordFromAddress(wantOwner), nil
			})

			got, err := client.ResolveBNSOwner("Alpha" + suffix)
			if err != nil {
				t.Fatalf("ResolveBNSOwner() returned error: %v", err)
			}
			if got != wantOwner {
				t.Fatalf("ResolveBNSOwner() = %x, want %x", got, wantOwner)
			}
			if len(calls) != 1 {
				t.Fatalf("calls = %v, want 1 call", calls)
			}
		})
	}

	t.Run("zero storage word on Base returns errEmptyBNSresult", func(t *testing.T) {
		client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
			return []byte{}, nil
		})
		_, err := client.ResolveBNSOwner("alpha.base")
		if !errors.Is(err, errEmptyBNSresult) {
			t.Fatalf("ResolveBNSOwner() err = %v, want %v", err, errEmptyBNSresult)
		}
	})

	t.Run("diode suffix queries Diode L1 without Base fallback", func(t *testing.T) {
		withTempDB(t, func() {
			diodeErr := errors.New("diode lookup failed")
			var methods []string
			client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
				methods = append(methods, method)
				if method == "getaccountvalue" {
					if account := args[1].([]byte); !bytes.Equal(account, contract.BNSAddr[:]) {
						t.Fatalf("account = %x, want BNSAddr %x", account, contract.BNSAddr)
					}
					if key := args[2].([]byte); !bytes.Equal(key, wantKey) {
						t.Fatalf("key = %x, want %x", key, wantKey)
					}
					return nil, diodeErr
				}
				t.Fatalf("unexpected method %q", method)
				return nil, nil
			})

			_, err := client.ResolveBNSOwner("Alpha.diode")
			if !errors.Is(err, diodeErr) {
				t.Fatalf("ResolveBNSOwner() err = %v, want %v", err, diodeErr)
			}
			if len(methods) != 1 || methods[0] != "getaccountvalue" {
				t.Fatalf("methods = %v, want [getaccountvalue]", methods)
			}
		})
	})

	t.Run("bare name falls back from Diode L1 error to Base", func(t *testing.T) {
		withTempDB(t, func() {
			var methods []string
			client := newBaseAccountTestClient(t, func(method string, args ...interface{}) (interface{}, error) {
				methods = append(methods, method)
				switch method {
				case "getaccountvalue":
					return nil, errors.New("not on diode")
				case "base:getaccountvalue":
					if account := args[1].([]byte); !bytes.Equal(account, contract.BaseBNSAddr[:]) {
						t.Fatalf("account = %x, want BaseBNSAddr %x", account, contract.BaseBNSAddr)
					}
					if key := args[2].([]byte); !bytes.Equal(key, wantKey) {
						t.Fatalf("key = %x, want %x", key, wantKey)
					}
					return storageWordFromAddress(wantOwner), nil
				default:
					t.Fatalf("unexpected method %q", method)
					return nil, nil
				}
			})

			got, err := client.ResolveBNSOwner("Alpha")
			if err != nil {
				t.Fatalf("ResolveBNSOwner() returned error: %v", err)
			}
			if got != wantOwner {
				t.Fatalf("ResolveBNSOwner() = %x, want %x", got, wantOwner)
			}
			if strings.Join(methods, ",") != "getaccountvalue,base:getaccountvalue" {
				t.Fatalf("methods = %v, want [getaccountvalue base:getaccountvalue]", methods)
			}
		})
	})
}
