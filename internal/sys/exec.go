package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// CommandResult captures stdout, stderr, and exit code of an executed command.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes external binaries using explicit argument arrays (never sh -c).
type Runner interface {
	Run(ctx context.Context, bin string, args ...string) (CommandResult, error)
}

// EnvRunner optionally extends Runner for commands requiring secret environment variables.
type EnvRunner interface {
	Runner
	RunWithEnv(ctx context.Context, extraEnv []string, bin string, args ...string) (CommandResult, error)
}

// StdinRunner optionally extends Runner for commands accepting stdin input (e.g. iptables-restore).
type StdinRunner interface {
	Runner
	RunWithStdin(ctx context.Context, stdin string, bin string, args ...string) (CommandResult, error)
}

// DirRunner optionally extends Runner for commands requiring a specific working directory.
type DirRunner interface {
	Runner
	RunInDir(ctx context.Context, dir, bin string, args ...string) (CommandResult, error)
}

// ExecRunner is the production Runner backed by os/exec.CommandContext.
type ExecRunner struct{}

// Run executes bin with args directly without invoking a shell.
func (e ExecRunner) Run(ctx context.Context, bin string, args ...string) (CommandResult, error) {
	return e.execInternal(ctx, nil, "", "", bin, args...)
}

// RunWithEnv executes bin with args and extraEnv (KEY=VALUE) without invoking a shell.
func (e ExecRunner) RunWithEnv(ctx context.Context, extraEnv []string, bin string, args ...string) (CommandResult, error) {
	return e.execInternal(ctx, extraEnv, "", "", bin, args...)
}

// RunWithStdin executes bin with args and supplies stdin directly without invoking a shell.
func (e ExecRunner) RunWithStdin(ctx context.Context, stdin string, bin string, args ...string) (CommandResult, error) {
	return e.execInternal(ctx, nil, stdin, "", bin, args...)
}

// RunInDir executes bin with args inside working directory dir without invoking a shell.
func (e ExecRunner) RunInDir(ctx context.Context, dir, bin string, args ...string) (CommandResult, error) {
	return e.execInternal(ctx, nil, "", dir, bin, args...)
}

func (ExecRunner) execInternal(ctx context.Context, extraEnv []string, stdin, dir, bin string, args ...string) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := CommandResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: 0,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		errDetail := strings.TrimSpace(res.Stderr)
		if errDetail == "" {
			errDetail = strings.TrimSpace(res.Stdout)
		}
		if errDetail == "" {
			errDetail = err.Error()
		}
		return res, fmt.Errorf("%s %s failed (exit %d): %s", bin, strings.Join(args, " "), res.ExitCode, errDetail)
	}
	return res, nil
}

// CommandExists checks whether bin is resolvable in PATH.
func CommandExists(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}
