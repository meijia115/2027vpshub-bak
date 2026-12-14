package sys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockCall struct {
	bin  string
	args []string
}

type mockRunner struct {
	calls []mockCall
	fn    func(bin string, args ...string) (CommandResult, error)
}

func (m *mockRunner) Run(_ context.Context, bin string, args ...string) (CommandResult, error) {
	m.calls = append(m.calls, mockCall{bin: bin, args: append([]string(nil), args...)})
	return m.fn(bin, args...)
}

func TestAtomicWriteAndApply_Success(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(target, []byte("old-config"), 0644); err != nil {
		t.Fatal(err)
	}

	runner := &mockRunner{
		fn: func(bin string, args ...string) (CommandResult, error) {
			return CommandResult{Stdout: "ok"}, nil
		},
	}

	err := AtomicWriteAndApply(context.Background(), runner, AtomicWriteSpec{
		TargetPath:    target,
		Content:       []byte("new-config"),
		Mode:          0644,
		ReloadService: "caddy",
		ValidateCmd: func(tmp string) (string, []string) {
			return "caddy", []string{"validate", "--config", tmp}
		},
	})
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != "new-config" {
		t.Fatalf("expected new-config, got %q", string(got))
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 commands (validate + reload), got %d", len(runner.calls))
	}
}

func TestAtomicWriteAndApply_ValidationFailsLeavesOriginalIntact(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(target, []byte("old-config"), 0644); err != nil {
		t.Fatal(err)
	}

	runner := &mockRunner{
		fn: func(bin string, args ...string) (CommandResult, error) {
			if bin == "caddy" {
				return CommandResult{Stderr: "syntax error line 3", ExitCode: 1}, errors.New("validate error")
			}
			return CommandResult{}, nil
		},
	}

	err := AtomicWriteAndApply(context.Background(), runner, AtomicWriteSpec{
		TargetPath:    target,
		Content:       []byte("broken-config"),
		ReloadService: "caddy",
		ValidateCmd: func(tmp string) (string, []string) {
			return "caddy", []string{"validate", "--config", tmp}
		},
	})
	if err == nil || !strings.Contains(err.Error(), "syntax error line 3") {
		t.Fatalf("expected validation error with stderr, got: %v", err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != "old-config" {
		t.Fatalf("expected original config preserved, got %q", string(got))
	}
}

func TestAtomicWriteAndApply_ReloadFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.json")
	if err := os.WriteFile(target, []byte(`{"valid":"old"}`), 0644); err != nil {
		t.Fatal(err)
	}

	reloadCalls := 0
	runner := &mockRunner{
		fn: func(bin string, args ...string) (CommandResult, error) {
			if bin == "systemctl" {
				reloadCalls++
				if reloadCalls == 1 {
					return CommandResult{Stderr: "xray exited 23", ExitCode: 1}, errors.New("reload failed")
				}
			}
			return CommandResult{}, nil
		},
	}

	err := AtomicWriteAndApply(context.Background(), runner, AtomicWriteSpec{
		TargetPath:    target,
		Content:       []byte(`{"valid":"new-but-fails-start"}`),
		ReloadService: "xray",
		ReloadAction:  "restart",
		ValidateCmd: func(tmp string) (string, []string) {
			return "xray", []string{"run", "-test", "-config", tmp}
		},
	})
	if err == nil || !strings.Contains(err.Error(), "xray exited 23") {
		t.Fatalf("expected rollback error containing stderr, got: %v", err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != `{"valid":"old"}` {
		t.Fatalf("expected automatic rollback to old config, got %q", string(got))
	}
	if reloadCalls != 2 {
		t.Fatalf("expected 2 systemctl calls (failed restart + rollback restart), got %d", reloadCalls)
	}
}

func TestAtomicWriteAndApply_PreservesFileExtensions(t *testing.T) {
	cases := []struct {
		filename string
		ext      string
	}{
		{filename: "config.json", ext: ".json"},
		{filename: "config.yaml", ext: ".yaml"},
		{filename: "config.dae", ext: ".dae"},
		{filename: "Caddyfile", ext: ""},
	}

	for _, tc := range cases {
		t.Run(tc.filename, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, tc.filename)
			var seenTmp string

			runner := &mockRunner{
				fn: func(bin string, args ...string) (CommandResult, error) {
					if bin == "validator" && len(args) > 0 {
						seenTmp = args[len(args)-1]
					}
					return CommandResult{}, nil
				},
			}

			err := AtomicWriteAndApply(context.Background(), runner, AtomicWriteSpec{
				TargetPath: target,
				Content:    []byte("test-body"),
				ValidateCmd: func(tmp string) (string, []string) {
					return "validator", []string{"--check", tmp}
				},
			})
			if err != nil {
				t.Fatalf("AtomicWriteAndApply(%s): %v", tc.filename, err)
			}
			if seenTmp == "" {
				t.Fatalf("validator was not invoked for %s", tc.filename)
			}
			if filepath.Dir(seenTmp) != dir {
				t.Fatalf("expected temp file in %q, got %q", dir, seenTmp)
			}
			base := filepath.Base(seenTmp)
			expectedPrefix := "." + tc.filename + ".tmp-"
			if !strings.HasPrefix(base, expectedPrefix) {
				t.Fatalf("expected temp filename prefix %q, got %q", expectedPrefix, base)
			}
			if tc.ext != "" {
				if filepath.Ext(base) != tc.ext {
					t.Fatalf("expected extension %q, got %q (filename=%q)", tc.ext, filepath.Ext(base), base)
				}
			} else {
				rest := strings.TrimPrefix(base, expectedPrefix)
				if rest == "" || strings.Contains(rest, ".") {
					t.Fatalf("expected no extra extension suffix after %q, got %q", expectedPrefix, base)
				}
			}
		})
	}
}
