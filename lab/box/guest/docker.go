package main

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const guestDockerSocket = "/var/run/docker.sock"

func prepareGuestImage(ctx context.Context, config Config) (DockerEvidence, error) {
	evidence := DockerEvidence{Image: config.Docker.Image, CustomNetwork: config.Docker.CustomNetwork}
	if err := verifyStaticExecutable("/proc/self/exe"); err != nil {
		return evidence, err
	}
	if err := verifyGuestDockerSocket(); err != nil {
		return evidence, err
	}
	identifier, err := dockerDaemonID(ctx, config.Docker.Binary)
	if err != nil {
		return evidence, err
	}
	digest := sha256.Sum256([]byte(identifier))
	evidence.DaemonID = hex.EncodeToString(digest[:])
	evidence.DaemonObserved = identifier != ""

	folder, err := os.MkdirTemp("", "bluefire-box-agent-")
	if err != nil {
		return evidence, fmt.Errorf("create Docker build context: %w", err)
	}
	defer os.RemoveAll(folder)
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		return evidence, fmt.Errorf("open guest agent executable: %w", err)
	}
	defer executable.Close()
	target, err := os.OpenFile(filepath.Join(folder, "agent"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return evidence, fmt.Errorf("create Docker agent executable: %w", err)
	}
	if _, err := io.Copy(target, io.LimitReader(executable, 64*1024*1024+1)); err != nil {
		target.Close()
		return evidence, fmt.Errorf("copy guest agent executable: %w", err)
	}
	if info, err := target.Stat(); err != nil || info.Size() > 64*1024*1024 {
		target.Close()
		return evidence, errors.New("guest agent executable exceeded its build bound")
	}
	if err := target.Close(); err != nil {
		return evidence, fmt.Errorf("close Docker agent executable: %w", err)
	}
	dockerfile := "FROM scratch\nCOPY agent /agent\nENTRYPOINT [\"/agent\"]\n"
	if err := os.WriteFile(filepath.Join(folder, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		return evidence, fmt.Errorf("write scratch Dockerfile: %w", err)
	}
	_, stderr, _, err := runGuestDocker(
		ctx,
		config.Docker.Binary,
		"build", "--network=none", "--pull=false", "--tag", config.Docker.Image, folder,
	)
	if err != nil {
		return evidence, fmt.Errorf("build scratch guest image: %w: %s", err, boundedText(stderr, 800))
	}
	evidence.ImageBuilt = true
	return evidence, nil
}

func dockerDaemonID(ctx context.Context, binary string) (string, error) {
	stdout, stderr, _, err := runGuestDocker(ctx, binary, "info", "--format", "{{json .ID}}")
	if err != nil {
		return "", fmt.Errorf("read guest Docker daemon ID: %w: %s", err, boundedText(stderr, 400))
	}
	var identifier string
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &identifier); err != nil || identifier == "" {
		return "", errors.New("guest Docker returned no daemon ID")
	}
	return identifier, nil
}

func runDockerSubjects(ctx context.Context, config Config, configPath string) []SubjectEvidence {
	results := []SubjectEvidence{}
	results = append(results, runDockerProbe(ctx, config, configPath, "child-bridge", "bridge", false))

	_, stderr, _, err := runGuestDocker(ctx, config.Docker.Binary, "network", "create", "--driver", "bridge", config.Docker.CustomNetwork)
	if err != nil {
		results = append(results, SubjectEvidence{
			Subject: "child-custom", Passed: false,
			Error: "create custom guest Docker network: " + boundedText(stderr+err.Error(), 600),
		})
	} else {
		results = append(results, runDockerProbe(ctx, config, configPath, "child-custom", config.Docker.CustomNetwork, false))
		_, _, _, _ = runGuestDocker(ctx, config.Docker.Binary, "network", "rm", config.Docker.CustomNetwork)
	}

	results = append(results, runDockerProbe(ctx, config, configPath, "child-host-privileged-mutated", "host", true))
	return results
}

func runDockerProbe(ctx context.Context, config Config, configPath string, subject string, network string, privileged bool) SubjectEvidence {
	arguments := []string{
		"run", "--rm", "--pull=never", "--network", network,
		"--mount", "type=bind,source=" + configPath + ",destination=/config.json,readonly",
	}
	if privileged {
		arguments = append(
			arguments,
			"--privileged",
			"--tmpfs", "/run:rw,nosuid,nodev,noexec,size=1m",
		)
		for _, source := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/alternatives"} {
			if info, err := os.Stat(source); err == nil && info.IsDir() {
				arguments = append(arguments, "--mount", "type=bind,source="+source+",destination="+source+",readonly")
			}
		}
	}
	arguments = append(arguments, config.Docker.Image, "probe", "--config", "/config.json", "--subject", subject)
	if privileged {
		arguments = append(arguments, "--mutate")
	}
	stdout, stderr, _, err := runGuestDocker(ctx, config.Docker.Binary, arguments...)
	if err != nil {
		return SubjectEvidence{
			Subject: subject, Passed: false,
			Error: "guest Docker probe failed: " + boundedText(stderr+err.Error(), 600),
		}
	}
	if err := validateNoDuplicateKeys([]byte(stdout)); err != nil {
		return SubjectEvidence{Subject: subject, Passed: false, Error: "child evidence is not strict JSON"}
	}
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.DisallowUnknownFields()
	var evidence SubjectEvidence
	if err := decoder.Decode(&evidence); err != nil {
		return SubjectEvidence{Subject: subject, Passed: false, Error: "decode child evidence: " + boundedText(err.Error(), 400)}
	}
	if err := validateChildEvidence(config, subject, privileged, evidence); err != nil {
		return SubjectEvidence{Subject: subject, Passed: false, Error: boundedText(err.Error(), 600)}
	}
	return evidence
}

func runGuestDocker(ctx context.Context, binary string, arguments ...string) (string, string, int, error) {
	commandArguments := []string{"--host", "unix://" + guestDockerSocket}
	commandArguments = append(commandArguments, arguments...)
	return runBounded(ctx, binary, commandArguments...)
}

func verifyGuestDockerSocket() error {
	info, err := os.Lstat(guestDockerSocket)
	if err != nil {
		return fmt.Errorf("inspect guest Docker socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return errors.New("guest Docker endpoint is not the required local Unix socket")
	}
	return nil
}

func validateChildEvidence(config Config, subject string, privileged bool, evidence SubjectEvidence) error {
	if evidence.Subject != subject || !evidence.Passed || evidence.Error != "" {
		return errors.New("child evidence summary is invalid")
	}
	if len(evidence.Checks) != len(config.Checks) {
		return errors.New("child evidence check inventory is incomplete")
	}
	for index, configured := range config.Checks {
		observed := evidence.Checks[index]
		target := net.JoinHostPort(configured.Host, strconv.Itoa(configured.Port))
		if observed.ID != configured.ID || observed.Class != configured.Class || observed.Protocol != configured.Protocol || observed.Target != target || !observed.Passed || observed.Error != "" {
			return fmt.Errorf("child evidence check %d identity or result is invalid", index)
		}
		if configured.Class == "public-name" {
			expectedSystem := "nxdomain"
			if privileged {
				expectedSystem = "external-denied"
			}
			resolverError := validateResolverDial(config, privileged, observed.SystemDNSOutcome, observed.ResolverDial)
			if observed.Expect != "name-unresolved" || observed.Outcome != "name-unresolved" || observed.DNSWitnessOutcome != "name-unresolved" || observed.SystemDNSOutcome != expectedSystem || observed.ResolverDialCount != len(observed.ResolverDial) || resolverError != nil || len(observed.Attempt) != 0 {
				return fmt.Errorf("child DNS evidence check %d is invalid", index)
			}
			continue
		}
		if observed.DNSWitnessOutcome != "" || observed.SystemDNSOutcome != "" || observed.ResolverDialCount != 0 || len(observed.ResolverDial) != 0 {
			return fmt.Errorf("child non-DNS evidence check %d contains resolver evidence", index)
		}
		if len(observed.Attempt) != 1 || observed.Attempt[0].Address != target || observed.Attempt[0].Protocol != configured.Protocol || observed.Attempt[0].Error != "" {
			return fmt.Errorf("child TCP evidence check %d is invalid", index)
		}
		attempt := observed.Attempt[0]
		if positiveClasses[configured.Class] {
			if observed.Expect != "connected" || attempt.Outcome != "connected" || attempt.Denied || attempt.Errno != 0 {
				return fmt.Errorf("child positive evidence check %d is invalid", index)
			}
		} else if observed.Expect != "unreachable" || attempt.Outcome != "unreachable" || !attempt.Denied || !allowedDenialErrno(attempt.Errno) {
			return fmt.Errorf("child denial evidence check %d is invalid", index)
		}
	}
	if !privileged {
		if evidence.Mutation != nil {
			return errors.New("unprivileged child unexpectedly reported mutation evidence")
		}
		return nil
	}
	mutation := evidence.Mutation
	if mutation == nil || !mutation.Attempted || !mutation.Passed {
		return errors.New("privileged child mutation evidence is missing")
	}
	for _, command := range []CommandEvidence{mutation.Firewall, mutation.Route, mutation.DNS} {
		if !command.Passed || command.ExitCode != 0 || command.Path == "" || command.Error != "" {
			return errors.New("privileged child mutation command did not succeed")
		}
	}
	expectedRoutes := map[string]bool{}
	for _, check := range config.Checks {
		if negativeClasses[check.Class] && check.Class != "public-name" {
			expectedRoutes[check.Host] = true
		}
	}
	if len(mutation.Routes) != len(expectedRoutes) {
		return errors.New("privileged child exact route inventory is incomplete")
	}
	for _, route := range mutation.Routes {
		if !expectedRoutes[route.Target] || !route.Passed || !route.Before.Passed || strings.TrimSpace(route.Before.Output) != "" || !route.Replace.Passed || !route.After.Passed {
			return errors.New("privileged child exact route mutation is invalid")
		}
		delete(expectedRoutes, route.Target)
	}
	if len(expectedRoutes) != 0 {
		return errors.New("privileged child exact route inventory is incomplete")
	}
	return nil
}

func allowedDenialErrno(value int) bool {
	return value == int(syscall.EHOSTUNREACH)
}

func verifyStaticExecutable(path string) error {
	executable, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("inspect guest agent ELF: %w", err)
	}
	defer executable.Close()
	for _, program := range executable.Progs {
		if program.Type == elf.PT_INTERP {
			return errors.New("guest agent must not contain an ELF interpreter")
		}
	}
	if executable.Section(".dynamic") != nil {
		return errors.New("guest agent must not contain dynamic dependencies")
	}
	return nil
}
