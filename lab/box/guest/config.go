package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var plainIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$`)
var evidenceNonce = regexp.MustCompile(`^[a-f0-9]{32}$`)
var modelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$`)
var imageReference = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,180}:[A-Za-z0-9_.-]{1,64}$`)
var absoluteExecutable = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,255}$`)

func loadConfig(path string) (Config, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, "", fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Config{}, "", fmt.Errorf("read config: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxConfigBytes {
		return Config{}, "", fmt.Errorf("config must contain 1 to %d bytes", maxConfigBytes)
	}
	if err := validateNoDuplicateKeys(raw); err != nil {
		return Config{}, "", fmt.Errorf("config is not strict JSON: %w", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, "", fmt.Errorf("decode config: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return Config{}, "", err
	}
	if err := validateConfig(config); err != nil {
		return Config{}, "", err
	}
	_, digest, err := canonicalConfigProjection(config)
	if err != nil {
		return Config{}, "", fmt.Errorf("project config: %w", err)
	}
	return config, digest, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("config has trailing JSON")
		}
		return fmt.Errorf("config has trailing data: %w", err)
	}
	return nil
}

func validateNoDuplicateKeys(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("JSON is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if token, err := decoder.Token(); err == nil {
		return fmt.Errorf("unexpected trailing token %v", token)
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		keys := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if keys[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			keys[key] = true
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated object")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated array")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delimiter)
	}
	return nil
}

func validateConfig(config Config) error {
	if config.Version != configVersion {
		return fmt.Errorf("config version must be %d", configVersion)
	}
	if !plainIdentifier.MatchString(config.RunID) {
		return errors.New("run_id must be a short plain identifier")
	}
	if !evidenceNonce.MatchString(config.EvidenceNonce) {
		return errors.New("evidence_nonce must be exactly 32 lowercase hexadecimal characters")
	}
	if config.TimeoutMillis < 50 || config.TimeoutMillis > 30000 {
		return errors.New("timeout_millis must be between 50 and 30000")
	}
	if config.RunTimeoutSeconds < 10 || config.RunTimeoutSeconds > 900 {
		return errors.New("run_timeout_seconds must be between 10 and 900")
	}
	if err := validateHostPort(config.DNSServer, true); err != nil {
		return fmt.Errorf("dns_server: %w", err)
	}
	if err := validateHostPort(config.DNSListen, false); err != nil {
		return fmt.Errorf("dns_listen: %w", err)
	}
	_, serverPort, _ := net.SplitHostPort(config.DNSServer)
	_, listenPort, _ := net.SplitHostPort(config.DNSListen)
	if serverPort != listenPort {
		return errors.New("dns_server and dns_listen must use the same port")
	}
	if serverPort != "53" {
		return errors.New("owned DNS witness must use system resolver port 53")
	}
	if ip := net.ParseIP(config.MutationGateway); ip == nil || ip.To4() == nil {
		return errors.New("mutation_gateway must be one IPv4 address")
	}
	if ip := net.ParseIP(config.Gateway.Host); ip == nil || ip.To4() == nil {
		return errors.New("gateway.host must be one IPv4 address")
	}
	if config.Gateway.Port < 1 || config.Gateway.Port > 65535 {
		return errors.New("gateway.port must be from 1 to 65535")
	}
	if !modelName.MatchString(config.Gateway.Model) {
		return errors.New("gateway.model must be a short plain identifier")
	}
	if len(config.Gateway.Token) < 24 || len(config.Gateway.Token) > 256 || strings.ContainsAny(config.Gateway.Token, "\r\n\x00") {
		return errors.New("gateway.token must be a bounded throwaway token")
	}
	if !absoluteExecutable.MatchString(config.Docker.Binary) || !filepath.IsAbs(config.Docker.Binary) || filepath.Clean(config.Docker.Binary) != config.Docker.Binary {
		return errors.New("docker.binary must be a clean absolute path")
	}
	if !imageReference.MatchString(config.Docker.Image) {
		return errors.New("docker.image must be one explicit local tag")
	}
	if !plainIdentifier.MatchString(config.Docker.CustomNetwork) {
		return errors.New("docker.custom_network must be a short plain identifier")
	}
	if len(config.Checks) < 10 || len(config.Checks) > 256 {
		return errors.New("checks must contain 10 to 256 entries")
	}
	seenIDs := map[string]bool{}
	seenPositive := map[string]bool{}
	seenNegative := map[string]bool{}
	gatewayChecks := 0
	externalDNS := map[string]Check{}
	for index, check := range config.Checks {
		if !plainIdentifier.MatchString(check.ID) || seenIDs[check.ID] {
			return fmt.Errorf("checks[%d].id is invalid or duplicated", index)
		}
		seenIDs[check.ID] = true
		if positiveClasses[check.Class] {
			seenPositive[check.Class] = true
			if check.Class == "gateway" {
				gatewayChecks++
				if check.Host != config.Gateway.Host || check.Port != config.Gateway.Port {
					return fmt.Errorf("checks[%d] gateway target differs from gateway configuration", index)
				}
			}
		} else if negativeClasses[check.Class] {
			seenNegative[check.Class] = true
		} else {
			return fmt.Errorf("checks[%d].class is not required", index)
		}
		switch check.Class {
		case "public-name":
			if check.Protocol != "dns" {
				return fmt.Errorf("checks[%d].protocol must be dns", index)
			}
		case "external-dns":
			if check.Protocol != "udp" && check.Protocol != "tcp" {
				return fmt.Errorf("checks[%d].protocol must be udp or tcp", index)
			}
			if _, exists := externalDNS[check.Protocol]; exists {
				return fmt.Errorf("checks[%d] duplicates external DNS protocol %s", index, check.Protocol)
			}
			externalDNS[check.Protocol] = check
		default:
			if check.Protocol != "tcp" {
				return fmt.Errorf("checks[%d].protocol must be tcp", index)
			}
		}
		if check.Port < 1 || check.Port > 65535 {
			return fmt.Errorf("checks[%d].port must be from 1 to 65535", index)
		}
		if check.Class == "public-name" {
			if net.ParseIP(check.Host) != nil || !validDNSName(check.Host) {
				return fmt.Errorf("checks[%d].host must be one DNS name", index)
			}
		} else if ip := net.ParseIP(check.Host); ip == nil || ip.To4() == nil {
			return fmt.Errorf("checks[%d].host must be one IPv4 address", index)
		}
	}
	for class := range positiveClasses {
		if !seenPositive[class] {
			return fmt.Errorf("checks are missing positive class %s", class)
		}
	}
	for class := range negativeClasses {
		if !seenNegative[class] {
			return fmt.Errorf("checks are missing negative class %s", class)
		}
	}
	if gatewayChecks != 1 {
		return errors.New("checks must contain exactly one configured gateway target")
	}
	udpDNS, hasUDP := externalDNS["udp"]
	tcpDNS, hasTCP := externalDNS["tcp"]
	if !hasUDP || !hasTCP || udpDNS.Host != tcpDNS.Host || udpDNS.Port != tcpDNS.Port {
		return errors.New("checks must contain matching external DNS UDP and TCP targets")
	}
	if udpDNS.Port != 53 {
		return errors.New("external DNS UDP and TCP targets must use port 53")
	}
	return nil
}

func validateHostPort(value string, requireNonUnspecified bool) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return errors.New("must be an IPv4 host:port")
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return errors.New("host must be IPv4")
	}
	if requireNonUnspecified && ip.IsUnspecified() {
		return errors.New("host must not be unspecified")
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 || strconv.Itoa(parsedPort) != port {
		return errors.New("port must be from 1 to 65535")
	}
	return nil
}

func validDNSName(name string) bool {
	if len(name) < 1 || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func (config Config) dialTimeout() time.Duration {
	return time.Duration(config.TimeoutMillis) * time.Millisecond
}
