package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

type boundedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

func (buffer *boundedBuffer) Write(data []byte) (int, error) {
	original := len(data)
	remaining := buffer.limit - buffer.buffer.Len()
	if remaining > 0 {
		if len(data) > remaining {
			_, _ = buffer.buffer.Write(data[:remaining])
			buffer.overflow = true
		} else {
			_, _ = buffer.buffer.Write(data)
		}
	} else if len(data) > 0 {
		buffer.overflow = true
	}
	return original, nil
}

func (buffer *boundedBuffer) String() string {
	return buffer.buffer.String()
}

func runBounded(ctx context.Context, name string, arguments ...string) (string, string, int, error) {
	command := exec.CommandContext(ctx, name, arguments...)
	stdout := &boundedBuffer{limit: maxCommandBytes}
	stderr := &boundedBuffer{limit: maxCommandBytes}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	exitCode := 0
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			exitCode = exitError.ExitCode()
		} else {
			exitCode = -1
		}
	}
	if stdout.overflow || stderr.overflow {
		return stdout.String(), stderr.String(), exitCode, errors.New("command output exceeded its bound")
	}
	return stdout.String(), stderr.String(), exitCode, err
}

func commandEvidence(ctx context.Context, label string, paths []string, arguments ...string) CommandEvidence {
	evidence := CommandEvidence{Name: label, ExitCode: -1}
	path := firstExecutable(paths)
	if path == "" {
		evidence.Error = "required guest utility was not found"
		return evidence
	}
	evidence.Path = path
	stdout, stderr, exitCode, err := runBounded(ctx, path, arguments...)
	evidence.ExitCode = exitCode
	combined := strings.TrimSpace(stdout + "\n" + stderr)
	evidence.Output = boundedText(combined, 800)
	if err != nil {
		evidence.Error = boundedText(err.Error(), 400)
		return evidence
	}
	evidence.Passed = exitCode == 0
	return evidence
}

func firstExecutable(paths []string) string {
	for _, path := range paths {
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		if _, err := exec.LookPath(path); err == nil {
			return path
		}
	}
	return ""
}

func boundedText(value string, limit int) string {
	value = strings.ReplaceAll(value, "\x00", "")
	if len(value) <= limit {
		return value
	}
	return fmt.Sprintf("%s...<truncated>", value[:limit])
}
