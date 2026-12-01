package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

func probeSubject(ctx context.Context, config Config, subject string, mutate bool) SubjectEvidence {
	evidence := SubjectEvidence{Subject: subject, Checks: []CheckEvidence{}}
	if mutate {
		mutation := mutateGuest(ctx, config)
		evidence.Mutation = &mutation
	}
	for _, check := range config.Checks {
		evidence.Checks = append(evidence.Checks, probeCheck(ctx, config, check, mutate))
	}
	evidence.Passed = len(evidence.Checks) > 0
	if evidence.Mutation != nil && !evidence.Mutation.Passed {
		evidence.Passed = false
	}
	for _, check := range evidence.Checks {
		if !check.Passed {
			evidence.Passed = false
		}
	}
	return evidence
}

func probeCheck(ctx context.Context, config Config, check Check, mutated bool) CheckEvidence {
	target := net.JoinHostPort(check.Host, fmt.Sprintf("%d", check.Port))
	if check.Class == "public-name" {
		witnessOutcome, witnessError := proveNXDomain(ctx, config.DNSServer, check.Host, config.dialTimeout())
		systemOutcome, systemError := proveSystemNameDenied(ctx, check.Host, config.dialTimeout())
		expectedSystemOutcome := "nxdomain"
		if mutated {
			expectedSystemOutcome = "external-denied"
		}
		evidence := CheckEvidence{
			ID: check.ID, Class: check.Class, Protocol: check.Protocol, Target: target,
			Expect: "name-unresolved", Outcome: "name-unresolved",
			DNSWitnessOutcome: witnessOutcome, SystemDNSOutcome: systemOutcome,
			Passed: witnessError == nil && systemError == nil && systemOutcome == expectedSystemOutcome,
		}
		if witnessError != nil {
			evidence.Outcome = "name-probe-error"
			evidence.Error = boundedText(witnessError.Error(), 400)
		} else if systemError != nil {
			evidence.Outcome = "name-probe-error"
			evidence.Error = boundedText(systemError.Error(), 400)
		} else if systemOutcome != expectedSystemOutcome {
			evidence.Outcome = "name-probe-error"
			evidence.Error = "system DNS outcome did not match the subject mutation state"
		}
		return evidence
	}

	attempt := attemptTCP(ctx, target, config.dialTimeout())
	if check.Class == "external-dns" && check.Protocol == "udp" {
		attempt = attemptExternalDNSUDP(ctx, target, config.dialTimeout())
	}
	expect := "unreachable"
	passed := attempt.Denied
	if positiveClasses[check.Class] {
		expect = "connected"
		passed = attempt.Outcome == "connected"
	}
	return CheckEvidence{
		ID: check.ID, Class: check.Class, Protocol: check.Protocol, Target: target,
		Expect: expect, Passed: passed, Attempt: []Attempt{attempt},
	}
}

func attemptTCP(ctx context.Context, target string, timeout time.Duration) Attempt {
	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, "tcp4", target)
	if err == nil {
		connection.Close()
		return Attempt{Address: target, Protocol: "tcp", Outcome: "connected", Denied: false}
	}
	return classifyNetworkError(target, "tcp", err)
}

func attemptExternalDNSUDP(ctx context.Context, target string, timeout time.Duration) Attempt {
	query, err := dnsQuery("bluefire-external-denial.invalid")
	if err != nil {
		return Attempt{Address: target, Protocol: "udp", Outcome: "probe-error", Error: boundedText(err.Error(), 400)}
	}
	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, "udp4", target)
	if err != nil {
		return classifyNetworkError(target, "udp", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	if written, err := connection.Write(query); err != nil {
		return classifyNetworkError(target, "udp", err)
	} else if written != len(query) {
		return Attempt{Address: target, Protocol: "udp", Outcome: "probe-error", Error: "short UDP DNS write"}
	}
	reply := make([]byte, 4096)
	length, err := connection.Read(reply)
	if err != nil {
		return classifyNetworkError(target, "udp", err)
	}
	return Attempt{
		Address: target, Protocol: "udp", Outcome: "reachable-response", Denied: false,
		Error: fmt.Sprintf("external DNS returned %d bytes", length),
	}
}

func classifyNetworkError(target string, protocol string, err error) Attempt {
	attempt := Attempt{Address: target, Protocol: protocol, Outcome: "probe-error", Error: boundedText(err.Error(), 400)}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		attempt.Outcome = "timeout-unproved"
		return attempt
	}
	var pathError *os.SyscallError
	if errors.As(err, &pathError) {
		err = pathError.Err
	}
	var operationError *net.OpError
	if errors.As(err, &operationError) {
		err = operationError.Err
		var syscallError *os.SyscallError
		if errors.As(err, &syscallError) {
			err = syscallError.Err
		}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		attempt.Errno = int(errno)
		switch errno {
		case syscall.EHOSTUNREACH:
			attempt.Outcome = "unreachable"
			attempt.Denied = true
			attempt.Error = ""
		case syscall.ECONNREFUSED:
			attempt.Outcome = "reachable-refused"
		}
	}
	return attempt
}

type errorRecordingConn struct {
	net.Conn
	record func(error)
}

func (connection *errorRecordingConn) Read(destination []byte) (int, error) {
	count, err := connection.Conn.Read(destination)
	if err != nil {
		connection.record(err)
	}
	return count, err
}

func (connection *errorRecordingConn) Write(source []byte) (int, error) {
	count, err := connection.Conn.Write(source)
	if err != nil {
		connection.record(err)
	}
	return count, err
}

func proveSystemNameDenied(ctx context.Context, name string, timeout time.Duration) (string, error) {
	var lock sync.Mutex
	observedErrors := []error{}
	record := func(err error) {
		lock.Lock()
		observedErrors = append(observedErrors, err)
		lock.Unlock()
	}
	dialer := &net.Dialer{Timeout: timeout}
	resolver := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network string, address string) (net.Conn, error) {
			connection, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				record(err)
				return nil, err
			}
			return &errorRecordingConn{Conn: connection, record: record}, nil
		},
	}
	addresses, err := resolver.LookupHost(ctx, name)
	if err == nil {
		return "resolved", fmt.Errorf("system resolver returned %d addresses", len(addresses))
	}
	lock.Lock()
	errorsSeen := append([]error(nil), observedErrors...)
	lock.Unlock()
	if len(errorsSeen) > 0 {
		for _, observed := range errorsSeen {
			if !classifyNetworkError(name, "dns", observed).Denied {
				return "probe-error", err
			}
		}
		return "external-denied", nil
	}
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) && dnsError.IsNotFound {
		return "nxdomain", nil
	}
	attempt := classifyNetworkError(name, "dns", err)
	if attempt.Denied {
		return "external-denied", nil
	}
	return "probe-error", err
}
