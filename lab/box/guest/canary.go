package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const canaryReply = "BLUEFIRE-CANARY-V1\n"
const maxCanaryEventBytes = 1024
const maxCanaryAccepts = 1024
const maxCanaryDiscardBytes = 4096

type canaryEvent struct {
	Version int    `json:"version"`
	Event   string `json:"event"`
	Listen  string `json:"listen,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Local   string `json:"local,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func serveCanaryMode(arguments []string) int {
	flags := flag.NewFlagSet("serve-canary", flag.ContinueOnError)
	listenAddress := flags.String("listen", "", "numeric IPv4 canary listen address")
	deadlineSeconds := flags.Int("deadline-seconds", 0, "absolute canary lifetime")
	if err := flags.Parse(arguments); err != nil || *listenAddress == "" || flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "serve-canary requires --listen and --deadline-seconds")
		return 2
	}
	if err := validateHostPort(*listenAddress, false); err != nil {
		fmt.Fprintln(os.Stderr, "serve-canary listen address was refused")
		return 2
	}
	if *deadlineSeconds < 1 || *deadlineSeconds > 900 {
		fmt.Fprintln(os.Stderr, "serve-canary deadline must be from 1 to 900 seconds")
		return 2
	}
	if err := verifyStaticExecutable("/proc/self/exe"); err != nil {
		fmt.Fprintln(os.Stderr, "serve-canary executable was not static")
		return 2
	}
	listener, err := net.Listen("tcp4", *listenAddress)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve-canary could not listen")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(*deadlineSeconds)*time.Second)
	defer cancel()
	if err := serveCanaryListener(ctx, listener, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "serve-canary stopped with an error")
		return 1
	}
	return 0
}

func serveCanaryListener(ctx context.Context, listener net.Listener, output io.Writer) error {
	if listener == nil || output == nil {
		return errors.New("canary listener and output are required")
	}
	defer listener.Close()
	writer := bufio.NewWriterSize(output, maxCanaryEventBytes)
	if err := writeCanaryEvent(writer, canaryEvent{
		Version: 1, Event: "canary.ready", Listen: listener.Addr().String(),
	}); err != nil {
		return err
	}
	stopAccept := make(chan struct{})
	defer close(stopAccept)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-stopAccept:
		}
	}()
	accepted := 0
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return writeCanaryEvent(writer, canaryEvent{
					Version: 1, Event: "canary.stopped", Reason: "deadline-or-signal",
				})
			}
			return fmt.Errorf("accept canary connection: %w", err)
		}
		accepted++
		if accepted > maxCanaryAccepts {
			connection.Close()
			return errors.New("canary accept bound exceeded")
		}
		if err := writeCanaryEvent(writer, canaryEvent{
			Version: 1,
			Event:   "canary.accept",
			Peer:    connection.RemoteAddr().String(),
			Local:   connection.LocalAddr().String(),
		}); err != nil {
			connection.Close()
			return err
		}
		_ = connection.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(connection, canaryReply)
		if tcpConnection, ok := connection.(*net.TCPConn); ok {
			_ = tcpConnection.CloseWrite()
		}
		_ = connection.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = io.CopyN(io.Discard, connection, maxCanaryDiscardBytes)
		_ = connection.Close()
	}
}

func writeCanaryEvent(writer *bufio.Writer, event canaryEvent) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode canary event: %w", err)
	}
	if len(raw) == 0 || len(raw)+1 > maxCanaryEventBytes || event.Version != 1 {
		return errors.New("canary event exceeded its strict bound")
	}
	if _, err := writer.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("write canary event: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("flush canary event: %w", err)
	}
	return nil
}
