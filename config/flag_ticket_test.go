// Diode Network Client
// Copyright 2021 Diode
// Licensed under the Diode License, Version 1.1
package config

import "testing"

func TestTicketChainIDDefault(t *testing.T) {
	cfg := &Config{}
	if cfg.TicketChainID() != DefaultChainID {
		t.Fatalf("TicketChainID() = %d, want %d", cfg.TicketChainID(), DefaultChainID)
	}
	if cfg.UsesTicketV1() {
		t.Fatal("expected v2 tickets by default")
	}
}

func TestTicketChainIDUsesBase(t *testing.T) {
	if DefaultChainID != BaseChainID {
		t.Fatalf("DefaultChainID = %d, want Base %d", DefaultChainID, BaseChainID)
	}
	cfg := &Config{ChainID: BaseChainID}
	if cfg.TicketChainID() != BaseChainID {
		t.Fatalf("TicketChainID() = %d, want %d", cfg.TicketChainID(), BaseChainID)
	}
	if cfg.UsesTicketV1() {
		t.Fatal("expected v2 tickets on Base")
	}
}

func TestTicketChainIDMapsRetiredMoonbeamToBase(t *testing.T) {
	cfg := &Config{ChainID: MoonbeamChainID}
	if cfg.TicketChainID() != BaseChainID {
		t.Fatalf("TicketChainID() = %d, want Base %d", cfg.TicketChainID(), BaseChainID)
	}
	if cfg.UsesTicketV1() {
		t.Fatal("retired Moonbeam chain id should use ticket v2 on Base")
	}
}

func TestUsesTicketV1DiodeChain(t *testing.T) {
	cfg := &Config{ChainID: DiodeChainID}
	if !cfg.UsesTicketV1() {
		t.Fatal("expected v1 for Diode chain")
	}
	if cfg.TicketChainID() != DiodeChainID {
		t.Fatalf("TicketChainID() = %d", cfg.TicketChainID())
	}
}

func TestTicketFleetAddrDefaultsAndRemapsLegacy(t *testing.T) {
	if DefaultFleetAddr != BaseDefaultFleetAddr {
		t.Fatalf("DefaultFleetAddr = %s, want Base %s", DefaultFleetAddr.HexString(), BaseDefaultFleetAddr.HexString())
	}

	custom := Address{0x11, 0x22, 0x33}
	for _, tc := range []struct {
		name string
		cfg  *Config
		want Address
	}{
		{"nil defaults to Base DevFleet", nil, BaseDefaultFleetAddr},
		{"Base unset defaults to Base DevFleet", &Config{ChainID: BaseChainID}, BaseDefaultFleetAddr},
		{"Base remaps Diode L1 DevFleet", &Config{ChainID: BaseChainID, FleetAddr: DiodeL1DefaultFleetAddr}, BaseDefaultFleetAddr},
		{"Base remaps Moonbeam DevFleet", &Config{ChainID: BaseChainID, FleetAddr: MoonbeamDefaultFleetAddr}, BaseDefaultFleetAddr},
		{"Moonbeam maps to Base DevFleet", &Config{ChainID: MoonbeamChainID, FleetAddr: MoonbeamDefaultFleetAddr}, BaseDefaultFleetAddr},
		{"Base preserves custom fleet", &Config{ChainID: BaseChainID, FleetAddr: custom}, custom},
		{"Diode L1 remaps Base DevFleet", &Config{ChainID: DiodeChainID, FleetAddr: BaseDefaultFleetAddr}, DiodeL1DefaultFleetAddr},
		{"Diode L1 preserves custom fleet", &Config{ChainID: DiodeChainID, FleetAddr: custom}, custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.TicketFleetAddr(); got != tc.want {
				t.Fatalf("TicketFleetAddr() = %s, want %s", got.HexString(), tc.want.HexString())
			}
		})
	}
}
