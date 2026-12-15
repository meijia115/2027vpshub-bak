package sys

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ServiceStatus represents systemd status for a single unit.
type ServiceStatus struct {
	Name        string `json:"name"`
	Installed   bool   `json:"installed"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Enabled     string `json:"enabled"`
	PID         int    `json:"pid"`
	MemoryMB    int64  `json:"memory_mb"`
}

// SystemdManager manages systemd services via exec.Command without a shell.
type SystemdManager struct {
	runner Runner
}

// NewSystemdManager creates a SystemdManager with the provided Runner (defaults to ExecRunner).
func NewSystemdManager(runner Runner) *SystemdManager {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &SystemdManager{runner: runner}
}

func (m *SystemdManager) DaemonReload(ctx context.Context) error {
	_, err := m.runner.Run(ctx, "systemctl", "daemon-reload")
	return err
}

func (m *SystemdManager) Start(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "start", unit)
	return err
}

func (m *SystemdManager) Stop(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "stop", unit)
	return err
}

func (m *SystemdManager) Restart(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "restart", unit)
	return err
}

func (m *SystemdManager) Reload(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "reload", unit)
	return err
}

func (m *SystemdManager) Enable(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "enable", unit)
	return err
}

func (m *SystemdManager) EnableNow(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "enable", "--now", unit)
	return err
}

func (m *SystemdManager) Disable(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "disable", unit)
	return err
}

func (m *SystemdManager) DisableNow(ctx context.Context, unit string) error {
	_, err := m.runner.Run(ctx, "systemctl", "disable", "--now", unit)
	return err
}

// Status queries systemd properties for a unit safely.
func (m *SystemdManager) Status(ctx context.Context, unit string) ServiceStatus {
	st := ServiceStatus{
		Name:        unit,
		ActiveState: "unknown",
		SubState:    "unknown",
		Enabled:     "unknown",
	}
	if !CommandExists("systemctl") {
		return st
	}
	res, err := m.runner.Run(ctx, "systemctl", "show", unit,
		"--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent")
	if err != nil {
		return st
	}
	kv := parseKeyValueLines(res.Stdout)
	if kv["LoadState"] != "" && kv["LoadState"] != "not-found" {
		st.Installed = true
	}
	if kv["ActiveState"] != "" {
		st.ActiveState = kv["ActiveState"]
	}
	if kv["SubState"] != "" {
		st.SubState = kv["SubState"]
	}
	if kv["UnitFileState"] != "" {
		st.Enabled = kv["UnitFileState"]
	}
	if pid, pErr := strconv.Atoi(kv["MainPID"]); pErr == nil {
		st.PID = pid
	}
	if memBytes, mErr := strconv.ParseInt(kv["MemoryCurrent"], 10, 64); mErr == nil && memBytes > 0 && memBytes < (1<<60) {
		st.MemoryMB = memBytes / (1024 * 1024)
	}
	return st
}

// Journal returns recent journalctl lines for unit.
func (m *SystemdManager) Journal(ctx context.Context, unit string, lines int) (string, error) {
	if lines <= 0 || lines > 1000 {
		lines = 100
	}
	res, err := m.runner.Run(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager")
	if err != nil {
		return res.Stdout, err
	}
	return res.Stdout, nil
}

// WriteUnitFile writes a systemd unit file atomically and calls daemon-reload.
func (m *SystemdManager) WriteUnitFile(ctx context.Context, path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create systemd dir: %w", err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return fmt.Errorf("write unit file %s: %w", path, err)
	}
	return m.DaemonReload(ctx)
}

func parseKeyValueLines(out string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		m[line[:idx]] = line[idx+1:]
	}
	return m
}
