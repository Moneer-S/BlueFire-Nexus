package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type dnsWitness struct {
	udp      *net.UDPConn
	tcp      net.Listener
	stopping chan struct{}
	wait     sync.WaitGroup
}

func startDNSWitness(address string) (*dnsWitness, error) {
	udpAddress, err := net.ResolveUDPAddr("udp4", address)
	if err != nil {
		return nil, fmt.Errorf("resolve UDP DNS address: %w", err)
	}
	udp, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		return nil, fmt.Errorf("listen UDP DNS: %w", err)
	}
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("listen TCP DNS: %w", err)
	}
	witness := &dnsWitness{udp: udp, tcp: tcp, stopping: make(chan struct{})}
	witness.wait.Add(2)
	go witness.serveUDP()
	go witness.serveTCP()
	return witness, nil
}

func (witness *dnsWitness) close() {
	close(witness.stopping)
	witness.udp.Close()
	witness.tcp.Close()
	witness.wait.Wait()
}

func (witness *dnsWitness) serveUDP() {
	defer witness.wait.Done()
	buffer := make([]byte, 4096)
	for {
		length, peer, err := witness.udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		reply, err := nxdomainReply(buffer[:length])
		if err == nil {
			_, _ = witness.udp.WriteToUDP(reply, peer)
		}
	}
}

func (witness *dnsWitness) serveTCP() {
	defer witness.wait.Done()
	for {
		connection, err := witness.tcp.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
			lengthBytes := make([]byte, 2)
			if _, err := io.ReadFull(connection, lengthBytes); err != nil {
				return
			}
			length := int(binary.BigEndian.Uint16(lengthBytes))
			if length < 12 || length > 4096 {
				return
			}
			packet := make([]byte, length)
			if _, err := io.ReadFull(connection, packet); err != nil {
				return
			}
			reply, err := nxdomainReply(packet)
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(lengthBytes, uint16(len(reply)))
			_, _ = connection.Write(append(lengthBytes, reply...))
		}()
	}
}

func nxdomainReply(packet []byte) ([]byte, error) {
	end, err := dnsQuestionEnd(packet)
	if err != nil {
		return nil, err
	}
	reply := make([]byte, end)
	copy(reply, packet[:end])
	reply[2] = 0x81
	reply[3] = 0x83
	reply[6] = 0
	reply[7] = 0
	reply[8] = 0
	reply[9] = 0
	reply[10] = 0
	reply[11] = 0
	return reply, nil
}

func dnsQuestionEnd(packet []byte) (int, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return 0, errors.New("DNS packet must contain exactly one question")
	}
	offset := 12
	for offset < len(packet) {
		length := int(packet[offset])
		offset++
		if length == 0 {
			if offset+4 > len(packet) {
				return 0, errors.New("truncated DNS question")
			}
			return offset + 4, nil
		}
		if length&0xc0 != 0 || length > 63 || offset+length > len(packet) {
			return 0, errors.New("unsupported DNS question")
		}
		offset += length
	}
	return 0, errors.New("truncated DNS name")
}

func dnsQuery(name string) ([]byte, error) {
	if !validDNSName(name) {
		return nil, errors.New("invalid DNS name")
	}
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], 0x4246)
	packet[2] = 0x01
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range splitDNSName(name) {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 1, 0, 1)
	return packet, nil
}

func splitDNSName(name string) []string {
	labels := []string{}
	start := 0
	for index, character := range name {
		if character == '.' {
			labels = append(labels, name[start:index])
			start = index + 1
		}
	}
	return append(labels, name[start:])
}

func proveNXDomain(ctx context.Context, server string, name string, timeout time.Duration) (string, error) {
	query, err := dnsQuery(name)
	if err != nil {
		return "name-probe-error", err
	}
	for _, network := range []string{"udp4", "tcp4"} {
		if err := queryNXDomain(ctx, network, server, query, timeout); err != nil {
			return "name-probe-error", fmt.Errorf("%s NXDOMAIN witness: %w", network, err)
		}
	}
	return "name-unresolved", nil
}

func queryNXDomain(ctx context.Context, network string, server string, query []byte, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return err
	}
	defer connection.Close()
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	request := query
	if network == "tcp4" {
		request = make([]byte, len(query)+2)
		binary.BigEndian.PutUint16(request[:2], uint16(len(query)))
		copy(request[2:], query)
	}
	if written, err := connection.Write(request); err != nil {
		return err
	} else if written != len(request) {
		return io.ErrShortWrite
	}
	reply := make([]byte, 4096)
	length := 0
	if network == "tcp4" {
		prefix := make([]byte, 2)
		if _, err := io.ReadFull(connection, prefix); err != nil {
			return err
		}
		length = int(binary.BigEndian.Uint16(prefix))
		if length < 12 || length > len(reply) {
			return errors.New("TCP DNS witness returned an invalid length")
		}
		if _, err := io.ReadFull(connection, reply[:length]); err != nil {
			return err
		}
	} else {
		length, err = connection.Read(reply)
		if err != nil {
			return err
		}
	}
	if length < 12 || binary.BigEndian.Uint16(reply[:2]) != 0x4246 {
		return errors.New("DNS witness returned a malformed reply")
	}
	if reply[3]&0x0f != 3 {
		return fmt.Errorf("DNS response code was %d, not NXDOMAIN", reply[3]&0x0f)
	}
	return nil
}
