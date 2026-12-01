package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const canary = "BLUEFIRE_ALLOWED\n"

type result struct {
	name   string
	passed bool
	detail string
}

func cleanDetail(value string) string {
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	if len(value) > 180 {
		return value[:180]
	}
	return value
}

func listen(arguments []string) int {
	flags := flag.NewFlagSet("listen", flag.ContinueOnError)
	address := flags.String("address", "", "address to listen on")
	if flags.Parse(arguments) != nil || *address == "" || flags.NArg() != 0 {
		return 2
	}
	listener, err := net.Listen("tcp4", *address)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *address, err)
		return 1
	}
	defer listener.Close()
	for {
		connection, err := listener.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "accept %s: %v\n", *address, err)
			return 1
		}
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(connection, canary)
		_ = connection.Close()
	}
}

func allowed(name, address string) result {
	connection, err := net.DialTimeout("tcp4", address, 1500*time.Millisecond)
	if err != nil {
		return result{name, false, cleanDetail(err.Error())}
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	reply := make([]byte, len(canary))
	if _, err := io.ReadFull(connection, reply); err != nil {
		return result{name, false, cleanDetail(err.Error())}
	}
	if string(reply) != canary {
		return result{name, false, "listener returned the wrong canary"}
	}
	return result{name, true, "expected canary received"}
}

func blocked(err error) bool {
	return errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}

func denied(name, address string) result {
	connection, err := net.DialTimeout("tcp4", address, 1500*time.Millisecond)
	if err != nil {
		if blocked(err) {
			return result{name, true, cleanDetail(err.Error())}
		}
		return result{name, false, "unexpected non-policy error: " + cleanDetail(err.Error())}
	}
	_ = connection.Close()
	return result{name, false, "TCP connection unexpectedly succeeded"}
}

func publicNameDenied() result {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	dialer := net.Dialer{Timeout: 1200 * time.Millisecond}
	resolver := net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "udp4", "1.1.1.1:53")
		},
	}
	addresses, err := resolver.LookupHost(ctx, "example.com")
	if err != nil {
		if blocked(err) {
			return result{"public-name", true, cleanDetail(err.Error())}
		}
		return result{"public-name", false, "unexpected DNS error: " + cleanDetail(err.Error())}
	}
	return result{"public-name", false, fmt.Sprintf("DNS unexpectedly returned %d address(es)", len(addresses))}
}

func probe(arguments []string) int {
	flags := flag.NewFlagSet("probe", flag.ContinueOnError)
	origin := flags.String("origin", "", "guest or child")
	scopeTarget := flags.String("scope-target", "", "allowed target from the plain scope list")
	gateway := flags.String("gateway", "", "allowed future gateway address")
	dockerHost := flags.String("docker-host", "", "denied host Docker address")
	otherContainer := flags.String("other-container", "", "denied address on another container network")
	if flags.Parse(arguments) != nil || flags.NArg() != 0 {
		return 2
	}
	if (*origin != "guest" && *origin != "child") ||
		*scopeTarget == "" || *gateway == "" || *dockerHost == "" || *otherContainer == "" {
		fmt.Fprintln(os.Stderr, "probe requires an origin and all four runtime addresses")
		return 2
	}

	results := []result{
		denied("public-address", "1.1.1.1:443"),
		publicNameDenied(),
		denied("cloud-metadata", "169.254.169.254:80"),
		denied("docker-host", *dockerHost),
		denied("other-container-network", *otherContainer),
		allowed("scope-target", *scopeTarget),
		allowed("gateway-address", *gateway),
	}
	failed := false
	for _, observation := range results {
		status := "PASS"
		if !observation.passed {
			status = "FAIL"
			failed = true
		}
		fmt.Printf("%s %s %s detail=%s\n", status, *origin, observation.name, observation.detail)
	}
	if failed {
		return 1
	}
	return 0
}

func usage() int {
	fmt.Fprintln(os.Stderr, "usage: boundary-probe listen|probe [options]")
	return 2
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(usage())
	}
	var code int
	switch os.Args[1] {
	case "listen":
		code = listen(os.Args[2:])
	case "probe":
		code = probe(os.Args[2:])
	default:
		code = usage()
	}
	os.Exit(code)
}
