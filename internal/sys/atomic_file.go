package sys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// AtomicWriteSpec describes an atomic config write with optional pre-commit validation and rollback.
type AtomicWriteSpec struct {
	TargetPath    string
	Content       []byte
	Mode          os.FileMode
	ValidateCmd   func(tmpPath string) (bin string, args []string)
	ReloadService string
	ReloadAction  string // "reload" (default) or "restart"
}

// AtomicWriteAndApply writes content to a temp file, validates it, backs up the existing file,
// atomically renames it into place, reloads the target systemd service, and rolls back on failure.
func AtomicWriteAndApply(ctx context.Context, runner Runner, spec AtomicWriteSpec) error {
	if spec.TargetPath == "" {
		return errors.New("target path cannot be empty")
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	mode := spec.Mode
	if mode == 0 {
		mode = 0644
	}
	reloadAction := spec.ReloadAction
	if reloadAction == "" {
		reloadAction = "reload"
	}

	dir := filepath.Dir(spec.TargetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}

	base := filepath.Base(spec.TargetPath)
	ext := filepath.Ext(base)
	tmpFile, err := os.CreateTemp(dir, "."+base+".tmp-*"+ext)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(spec.Content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if spec.ValidateCmd != nil {
		bin, args := spec.ValidateCmd(tmpPath)
		if bin != "" {
			if res, valErr := runner.Run(ctx, bin, args...); valErr != nil {
				return fmt.Errorf("validation failed (%s): %w | stderr: %s", bin, valErr, res.Stderr)
			}
		}
	}

	bakPath := spec.TargetPath + ".bak"
	hadOld := false
	if oldInfo, statErr := os.Stat(spec.TargetPath); statErr == nil {
		oldBytes, readErr := os.ReadFile(spec.TargetPath)
		if readErr != nil {
			return fmt.Errorf("read existing config for backup: %w", readErr)
		}
		if writeErr := os.WriteFile(bakPath, oldBytes, oldInfo.Mode().Perm()); writeErr != nil {
			return fmt.Errorf("write config backup: %w", writeErr)
		}
		hadOld = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat existing config: %w", statErr)
	}

	if err := os.Rename(tmpPath, spec.TargetPath); err != nil {
		return fmt.Errorf("atomic rename to %s: %w", spec.TargetPath, err)
	}
	cleanupTmp = false

	if spec.ReloadService != "" {
		if res, relErr := runner.Run(ctx, "systemctl", reloadAction, spec.ReloadService); relErr != nil {
			var rollbackErr error
			if hadOld {
				rollbackErr = os.Rename(bakPath, spec.TargetPath)
			} else {
				rollbackErr = os.Remove(spec.TargetPath)
			}
			_, restoreRelErr := runner.Run(ctx, "systemctl", reloadAction, spec.ReloadService)
			return fmt.Errorf("service %s %s failed (rolled back: rollbackErr=%v, restoreReloadErr=%v): %w | stderr: %s",
				spec.ReloadService, reloadAction, rollbackErr, restoreRelErr, relErr, res.Stderr)
		}
	}
	return nil
}
