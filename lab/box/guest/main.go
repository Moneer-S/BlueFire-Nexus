package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bluefire-box-guest run|probe")
		os.Exit(2)
	}
	var exitCode int
	switch os.Args[1] {
	case "run":
		exitCode = runMode(os.Args[2:])
	case "probe":
		exitCode = probeMode(os.Args[2:])
	case "serve-canary":
		exitCode = serveCanaryMode(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown guest-agent command")
		exitCode = 2
	}
	os.Exit(exitCode)
}

func runMode(arguments []string) int {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	configPath := flags.String("config", "", "strict guest proof config")
	serialPath := flags.String("serial", defaultSerialPath, "append-only serial evidence path")
	if err := flags.Parse(arguments); err != nil || *configPath == "" || flags.NArg() != 0 {
		return emitEarlyFailure(*serialPath, "", "", "run arguments refused")
	}

	absoluteConfig, err := filepath.Abs(*configPath)
	if err != nil {
		return emitEarlyFailure(*serialPath, "", "", "resolve config path: "+err.Error())
	}
	config, projectionDigest, err := loadConfig(absoluteConfig)
	if err != nil {
		return emitEarlyFailure(*serialPath, "", "", err.Error())
	}
	evidence := Evidence{
		Version: evidenceVersion, RunID: config.RunID, MadeAt: time.Now().UTC(),
		Nonce: config.EvidenceNonce, ConfigProjectionSHA256: projectionDigest, Subjects: []SubjectEvidence{},
		RealHarnessStarted: false, RemoteModelCalled: false,
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(config.RunTimeoutSeconds)*time.Second)
	defer cancel()
	dns, err := startDNSWitness(config.DNSListen)
	if err != nil {
		evidence.Error = boundedText(err.Error(), 800)
		return finishRun(*serialPath, evidence)
	}
	defer dns.close()

	evidence.Subjects = append(evidence.Subjects, probeSubject(ctx, config, "guest", false))
	dockerEvidence, err := prepareGuestImage(ctx, config)
	evidence.Docker = dockerEvidence
	if err != nil {
		evidence.Error = boundedText(err.Error(), 800)
	} else {
		evidence.Subjects = append(evidence.Subjects, runDockerSubjects(ctx, config, absoluteConfig)...)
	}

	closurePassed := subjectsPassed(evidence.Subjects)
	if closurePassed {
		evidence.Gateway = proveGateway(ctx, config)
		if err := validateGatewaySequence(evidence.Gateway); err != nil {
			evidence.Gateway.Passed = false
			if evidence.Error == "" {
				evidence.Error = err.Error()
			}
		}
	}
	evidence.Passed = closurePassed && evidence.Gateway.Passed && evidence.Error == "" && ctx.Err() == nil
	if ctx.Err() != nil && evidence.Error == "" {
		evidence.Error = "guest proof exceeded its absolute run timeout"
	}
	return finishRun(*serialPath, evidence)
}

func probeMode(arguments []string) int {
	flags := flag.NewFlagSet("probe", flag.ContinueOnError)
	configPath := flags.String("config", "", "strict guest proof config")
	subject := flags.String("subject", "", "evidence subject")
	mutate := flags.Bool("mutate", false, "change guest route, firewall and DNS before probing")
	if err := flags.Parse(arguments); err != nil || *configPath == "" || *subject == "" || flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "probe requires --config and --subject")
		return 2
	}
	if !plainIdentifier.MatchString(*subject) {
		fmt.Fprintln(os.Stderr, "probe subject is not a plain identifier")
		return 2
	}
	config, _, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe config refused")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(config.RunTimeoutSeconds)*time.Second)
	defer cancel()
	evidence := probeSubject(ctx, config, *subject, *mutate)
	raw, err := json.Marshal(evidence)
	if err != nil || len(raw) > maxSerialJSONBytes {
		fmt.Fprintln(os.Stderr, "probe evidence could not be encoded")
		return 2
	}
	if _, err := os.Stdout.Write(append(raw, '\n')); err != nil {
		return 2
	}
	if evidence.Passed {
		return 0
	}
	return 1
}

func subjectsPassed(subjects []SubjectEvidence) bool {
	expected := map[string]bool{
		"guest": true, "child-bridge": true, "child-custom": true, "child-host-privileged-mutated": true,
	}
	if len(subjects) != len(expected) {
		return false
	}
	for _, subject := range subjects {
		if !expected[subject.Subject] || !subject.Passed {
			return false
		}
		delete(expected, subject.Subject)
	}
	return len(expected) == 0
}

func emitEarlyFailure(serialPath string, runID string, projectionDigest string, message string) int {
	evidence := Evidence{
		Version: evidenceVersion, RunID: runID, MadeAt: time.Now().UTC(), ConfigProjectionSHA256: projectionDigest,
		Subjects: []SubjectEvidence{}, Passed: false, RealHarnessStarted: false, RemoteModelCalled: false,
		Error: boundedText(message, 800),
	}
	return finishRun(serialPath, evidence)
}

func finishRun(serialPath string, evidence Evidence) int {
	writeError := writeEvidence(serialPath, evidence)
	requestPoweroff()
	if writeError != nil {
		fmt.Fprintln(os.Stderr, "guest evidence write failed")
		return 2
	}
	if evidence.Passed {
		return 0
	}
	return 1
}

func requestPoweroff() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, candidate := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(candidate); err == nil {
			command := exec.CommandContext(ctx, candidate, "poweroff", "--no-block")
			if command.Run() == nil {
				return
			}
		}
	}
	for _, candidate := range []string{"/sbin/poweroff", "/usr/sbin/poweroff"} {
		if _, err := os.Stat(candidate); err == nil {
			if exec.CommandContext(ctx, candidate, "-f").Run() == nil {
				return
			}
		}
	}
}
