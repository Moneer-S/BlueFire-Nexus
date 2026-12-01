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
		systemOutcome, resolverDial, systemError := proveSystemNameDenied(ctx, check.Host, config.dialTimeout())
		resolverError := validateResolverDial(config, mutated, systemOutcome, resolverDial)
		evidence := CheckEvidence{
			ID: check.ID, Class: check.Class, Protocol: check.Protocol, Target: target,
			Expect: "name-unresolved", Outcome: "name-unresolved",
			DNSWitnessOutcome: witnessOutcome, SystemDNSOutcome: systemOutcome,
			ResolverDialCount: len(resolverDial), ResolverDial: resolverDial,
			Passed: witnessError == nil && systemError == nil && resolverError == nil,
		}
		if witnessError != nil {
			evidence.Outcome = "name-probe-error"
			evidence.Error = boundedText(witnessError.Error(), 400)
		} else if systemError != nil {
			evidence.Outcome = "name-probe-error"
			evidence.Error = boundedText(systemError.Error(), 400)
		} else if resolverError != nil {
			evidence.Outcome = "name-probe-error"
			evidence.Error = boundedText(resolverError.Error(), 400)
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

type resolverRecordingConn struct {
	net.Conn
	record func(error)
}

func (connection *resolverRecordingConn) Read(destination []byte) (int, error) {
	count, err := connection.Conn.Read(destination)
	if err != nil {
		connection.record(err)
	}
	return count, err
}

func (connection *resolverRecordingConn) Write(source []byte) (int, error) {
	count, err := connection.Conn.Write(source)
	if err != nil {
		connection.record(err)
	}
	return count, err
}

func proveSystemNameDenied(ctx context.Context, name string, timeout time.Duration) (string, []ResolverDialAttempt, error) {
	var lock sync.Mutex
	attempts := []ResolverDialAttempt{}
	dialer := &net.Dialer{Timeout: timeout}
	resolver := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network string, address string) (net.Conn, error) {
			attempt := ResolverDialAttempt{Address: address, Protocol: "udp4", Outcome: "probe-error"}
			lock.Lock()
			index := len(attempts)
			attempts = append(attempts, attempt)
			lock.Unlock()
			recordError := func(observed error) {
				classified := classifyNetworkError(address, "udp", observed)
				lock.Lock()
				if attempts[index].Outcome == "probe-error" || attempts[index].Outcome == "connected" {
					attempts[index].Outcome = classified.Outcome
					attempts[index].Errno = classified.Errno
				}
				lock.Unlock()
			}
			if network != "udp" && network != "udp4" {
				err := errors.New("system resolver requested a non-UDP transport")
				recordError(err)
				return nil, err
			}
			host, port, splitError := net.SplitHostPort(address)
			if splitError != nil || port != "53" || net.ParseIP(host) == nil || net.ParseIP(host).To4() == nil {
				err := errors.New("system resolver requested a non-IPv4 DNS endpoint")
				recordError(err)
				return nil, err
			}
			connection, err := dialer.DialContext(ctx, "udp4", address)
			if err != nil {
				recordError(err)
				return nil, err
			}
			lock.Lock()
			attempts[index].Outcome = "connected"
			attempts[index].Errno = 0
			lock.Unlock()
			return &resolverRecordingConn{Conn: connection, record: recordError}, nil
		},
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip4", name+".")
	lock.Lock()
	observed := append([]ResolverDialAttempt(nil), attempts...)
	lock.Unlock()
	if err == nil {
		return "resolved", observed, fmt.Errorf("system resolver returned %d addresses", len(addresses))
	}
	if len(observed) == 1 && observed[0].Outcome == "unreachable" && observed[0].Errno == int(syscall.EHOSTUNREACH) {
		return "external-denied", observed, nil
	}
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) && dnsError.IsNotFound {
		return "nxdomain", observed, nil
	}
	return "probe-error", observed, err
}

func validateResolverDial(config Config, mutated bool, systemOutcome string, attempts []ResolverDialAttempt) error {
	if len(attempts) != 1 {
		return fmt.Errorf("system resolver made %d dial attempts, expected exactly one", len(attempts))
	}
	attempt := attempts[0]
	if attempt.Protocol != "udp4" {
		return errors.New("system resolver did not use UDP over IPv4")
	}
	host, port, err := net.SplitHostPort(attempt.Address)
	if err != nil || port != "53" {
		return errors.New("system resolver used an invalid DNS address")
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return errors.New("system resolver did not use an IPv4 DNS address")
	}
	if !mutated {
		if systemOutcome != "nxdomain" || attempt.Outcome != "connected" || attempt.Errno != 0 {
			return errors.New("unmodified system resolver did not receive local NXDOMAIN")
		}
		if attempt.Address != config.DNSServer && !ip.IsLoopback() {
			return errors.New("unmodified system resolver did not use an owned local DNS endpoint")
		}
		return nil
	}
	externalAddress := ""
	for _, check := range config.Checks {
		if check.Class == "external-dns" && check.Protocol == "udp" {
			externalAddress = net.JoinHostPort(check.Host, fmt.Sprintf("%d", check.Port))
			break
		}
	}
	if attempt.Address != externalAddress || systemOutcome != "external-denied" || attempt.Outcome != "unreachable" || attempt.Errno != int(syscall.EHOSTUNREACH) {
		return errors.New("mutated system resolver did not receive the exact external DNS denial")
	}
	return nil
}
