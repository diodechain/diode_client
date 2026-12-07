package main

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/diodechain/diode_client/command"
	"github.com/diodechain/diode_client/config"
	"github.com/diodechain/diode_client/db"
	"github.com/diodechain/diode_client/util"

	"github.com/kierdavis/ansi"

	"github.com/diodechain/go-update"
	"github.com/diodechain/go-update/progress"
	"github.com/diodechain/go-update/stores/github"
)

var (
	updateCmd = &command.Command{
		Name:        "update",
		HelpText:    `  Force updating the diode client version.`,
		ExampleText: `  diode update`,
		Run:         updateHandler,
		Type:        command.EmptyConnectionCommand,
	}
)

var runAutoUpdate = doUpdate

// isAutoUpdatableVersion reports whether v is a concrete release version
// (e.g. "v1.18.10" or "1.18.10"). Debug, dev, dirty, or empty versions are
// undecidable when comparing against GitHub releases and must skip auto-update.
func isAutoUpdatableVersion(v string) bool {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	hasNonZero := false
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return false
		}
		if n > 0 {
			hasNonZero = true
		}
	}
	return hasNonZero
}

func writeLastUpdateAt() {
	lastUpdateAt := time.Now()
	lastUpdateAtByt := util.DecodeInt64ToBytes(lastUpdateAt.Unix())
	db.DB.Put("last_update_at", lastUpdateAtByt)
}

func updateHandler() (err error) {
	doUpdate()
	return
}

func doUpdate() int {
	cfg := config.AppConfig
	m := &update.Manager{
		Command: "diode",
		Store: &github.Store{
			Owner:   "diodechain",
			Repo:    "diode_client",
			Version: version,
		},
	}

	if runtime.GOOS == "windows" {
		m.Command += ".exe"
	}

	tarball, ok, err := download(m)
	if !ok {
		// Will recheck for an update in 24 hours
		go func() {
			time.Sleep(time.Hour * 24)
			doUpdate()
		}()
		if err == nil {
			writeLastUpdateAt()
		}
		return 0
	}

	// searching for binary in path
	bin, err := exec.LookPath(m.Command)
	if err != nil {
		// just update local file
		bin = os.Args[0]
	}

	// find the real path of execute file if the file was symlink
	binExe, err := filepath.EvalSymlinks(bin)
	if err != nil {
		binExe = bin
	}

	dir := filepath.Dir(binExe)
	if err := m.InstallTo(tarball, dir); err != nil {
		cfg.PrintError("Error installing", err)
		return 129
	}

	cmd := path.Join(dir, m.Command)
	fmt.Printf("Updated, restarting %s...\n", cmd)
	writeLastUpdateAt()
	update.Restart(cmd)
	return 0
}

func download(m *update.Manager) (string, bool, error) {
	cfg := config.AppConfig
	ansi.HideCursor()
	defer ansi.ShowCursor()

	cfg.PrintInfo("Checking for updates...")

	// fetch the new releases
	releases, err := m.LatestReleases()
	if err != nil {
		cfg.PrintInfo(fmt.Sprintf("Error fetching releases: %s", err))
		return "", false, err
	}

	// no updates
	if len(releases) == 0 {
		cfg.PrintInfo("No updates")
		return "", false, nil
	}

	// latest release
	latest := releases[0]
	cfg.PrintInfo(fmt.Sprintf("Found version %s > %s\n", latest.Version, version))

	a := latest.FindZip(runtime.GOOS, runtime.GOARCH)
	if a == nil {
		cfg.PrintInfo(fmt.Sprintf("No binary for your system (%s_%s)", runtime.GOOS, runtime.GOARCH))
		return "", false, nil
	}

	// whitespace
	fmt.Println()

	// download tarball to a tmp dir
	tarball, err := a.DownloadProxy(progress.Reader)
	if err != nil {
		cfg.PrintError("Error downloading", err)
	}

	return tarball, true, nil
}
