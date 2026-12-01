package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const configProjectionFile = "guest-config-projection.json"
const configProjectionToken = "BLUEFIRE-REDACTED-CLIENT-TOKEN"

func canonicalConfigProjection(config Config) ([]byte, string, error) {
	checks := make([]map[string]any, 0, len(config.Checks))
	for _, check := range config.Checks {
		checks = append(checks, map[string]any{
			"id":       check.ID,
			"class":    check.Class,
			"protocol": check.Protocol,
			"host":     check.Host,
			"port":     check.Port,
		})
	}
	projection := map[string]any{
		"version":             config.Version,
		"run_id":              config.RunID,
		"evidence_nonce":      config.EvidenceNonce,
		"timeout_millis":      config.TimeoutMillis,
		"run_timeout_seconds": config.RunTimeoutSeconds,
		"dns_server":          config.DNSServer,
		"dns_listen":          config.DNSListen,
		"mutation_gateway":    config.MutationGateway,
		"gateway": map[string]any{
			"host":  config.Gateway.Host,
			"port":  config.Gateway.Port,
			"model": config.Gateway.Model,
			"token": configProjectionToken,
		},
		"docker": map[string]any{
			"binary":         config.Docker.Binary,
			"image":          config.Docker.Image,
			"custom_network": config.Docker.CustomNetwork,
		},
		"checks": checks,
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(projection); err != nil {
		return nil, "", err
	}
	raw := bytes.TrimSuffix(encoded.Bytes(), []byte{'\n'})
	if len(raw) == 0 || len(raw) > maxConfigBytes {
		return nil, "", errors.New("guest config projection exceeded its bound")
	}
	digest := sha256.Sum256(raw)
	return raw, hex.EncodeToString(digest[:]), nil
}
