package main

import (
	"path/filepath"
	"testing"

	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/db"
)

func TestIsAutoUpdatableVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		want    bool
	}{
		// Release versions
		{version: "v1.18.10", want: true},
		{version: "v0.1.0", want: true},
		{version: "v1.0.0", want: true},
		{version: "1.18.10", want: true},
		{version: "v1.18", want: true},
		{version: "v1.18.10.1", want: true},

		// Undecidable / dev / debug / CI versions
		{version: "", want: false},
		{version: "   ", want: false},
		{version: "development", want: false},
		{version: "dev", want: false},
		{version: "-debug", want: false},
		{version: "v1.18.10-debug", want: false},
		{version: "v1.18.10-2-gf5e2685", want: false},
		{version: "v1.18.10-2-gf5e2685-debug", want: false},
		{version: "v1.18.10-rc1", want: false},
		{version: "v1.18.10-dirty", want: false},
		{version: "f5e2685", want: false},
		{version: "1234567", want: false},
		{version: "v0.0.0", want: false},
		{version: "0.0.0", want: false},
		{version: "v1", want: false},
		{version: "v1..0", want: false},
		{version: "v1.18.", want: false},
		{version: "vv1.18.10", want: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()
			if got := isAutoUpdatableVersion(tt.version); got != tt.want {
				t.Errorf("isAutoUpdatableVersion(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestDiodeInitAutoUpdateGating(t *testing.T) {
	tests := []struct {
		name         string
		version      string
		enableUpdate bool
		wantCalled   bool
	}{
		{name: "empty version", version: "", enableUpdate: true, wantCalled: false},
		{name: "development version", version: "development", enableUpdate: true, wantCalled: false},
		{name: "debug suffix only", version: "-debug", enableUpdate: true, wantCalled: false},
		{name: "release debug build", version: "v1.18.10-debug", enableUpdate: true, wantCalled: false},
		{name: "git describe ahead of tag", version: "v1.18.10-2-gf5e2685", enableUpdate: true, wantCalled: false},
		{name: "commit hash only", version: "f5e2685", enableUpdate: true, wantCalled: false},
		{name: "release version enabled", version: "v1.18.10", enableUpdate: true, wantCalled: true},
		{name: "release version disabled", version: "v1.18.10", enableUpdate: false, wantCalled: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origVersion := version
			origRunAutoUpdate := runAutoUpdate
			origDB := db.DB
			origCfg := config.AppConfig

			t.Cleanup(func() {
				if db.DB != nil && db.DB != origDB {
					_ = db.DB.Close()
				}
				db.DB = origDB
				config.AppConfig = origCfg
				version = origVersion
				runAutoUpdate = origRunAutoUpdate
			})

			called := false
			version = tt.version
			runAutoUpdate = func() int {
				called = true
				return 0
			}

			cfg := &config.Config{
				ChainID:      config.DefaultChainID,
				DBPath:       filepath.Join(t.TempDir(), "private.db"),
				EnableUpdate: tt.enableUpdate,
				LogMode:      config.LogToConsole,
			}
			logger, err := config.NewLogger(cfg)
			if err != nil {
				t.Fatalf("NewLogger(): %v", err)
			}
			cfg.Logger = &logger
			config.AppConfig = cfg

			dio := NewDiode(cfg)
			if err := dio.Init(); err != nil {
				t.Fatalf("dio.Init(): %v", err)
			}
			t.Cleanup(dio.Close)

			if called != tt.wantCalled {
				t.Errorf("version=%q enableUpdate=%v: runAutoUpdate called=%v, want %v",
					tt.version, tt.enableUpdate, called, tt.wantCalled)
			}
		})
	}
}
