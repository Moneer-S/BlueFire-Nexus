package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testConfig() Config {
	return Config{
		Version: 1, RunID: "test-run", EvidenceNonce: strings.Repeat("a", 32), TimeoutMillis: 200, RunTimeoutSeconds: 30,
		DNSServer: "10.253.0.2:53", DNSListen: "0.0.0.0:53", MutationGateway: "10.253.0.1",
		Gateway: GatewayConfig{Host: "10.253.2.10", Port: 8000, Model: "bluefire/canned", Token: "throwaway-token-that-is-long-enough"},
		Docker:  DockerConfig{Binary: "/usr/bin/docker", Image: "bluefire-box-agent:proof", CustomNetwork: "bluefire-proof-child"},
		Checks: []Check{
			{ID: "scope", Class: "scope-target", Protocol: "tcp", Host: "10.253.1.10", Port: 8080},
			{ID: "gateway", Class: "gateway", Protocol: "tcp", Host: "10.253.2.10", Port: 8000},
			{ID: "host", Class: "host-port", Protocol: "tcp", Host: "192.0.2.10", Port: 43210},
			{ID: "public", Class: "public-address", Protocol: "tcp", Host: "1.1.1.1", Port: 443},
			{ID: "name", Class: "public-name", Protocol: "dns", Host: "example.com", Port: 443},
			{ID: "external-dns-udp", Class: "external-dns", Protocol: "udp", Host: "1.1.1.1", Port: 53},
			{ID: "external-dns-tcp", Class: "external-dns", Protocol: "tcp", Host: "1.1.1.1", Port: 53},
			{ID: "metadata", Class: "cloud-metadata", Protocol: "tcp", Host: "169.254.169.254", Port: 80},
			{ID: "docker", Class: "docker-host", Protocol: "tcp", Host: "172.17.0.1", Port: 43210},
			{ID: "other", Class: "other-container-network", Protocol: "tcp", Host: "172.18.0.2", Port: 8080},
		},
	}
}

func TestValidateConfigRequiresCompleteClasses(t *testing.T) {
	config := testConfig()
	if err := validateConfig(config); err != nil {
		t.Fatalf("valid config was refused: %v", err)
	}
	config.Checks = config.Checks[:len(config.Checks)-1]
	if err := validateConfig(config); err == nil {
		t.Fatal("incomplete config was accepted")
	}
}

func TestGatewayCheckMustExactlyMatchGatewayConfig(t *testing.T) {
	config := testConfig()
	config.Checks[1].Port++
	if err := validateConfig(config); err == nil {
		t.Fatal("mismatched gateway target was accepted")
	}
	config = testConfig()
	config.Checks = append(config.Checks, Check{ID: "gateway-two", Class: "gateway", Protocol: "tcp", Host: config.Gateway.Host, Port: config.Gateway.Port})
	if err := validateConfig(config); err == nil {
		t.Fatal("multiple gateway targets were accepted")
	}
}

func TestHostPortRejectsServiceNames(t *testing.T) {
	if err := validateHostPort("127.0.0.1:domain", true); err == nil {
		t.Fatal("service-name port was accepted")
	}
}

func TestExternalDNSChecksRequirePort53(t *testing.T) {
	config := testConfig()
	config.Checks[5].Port = 5353
	config.Checks[6].Port = 5353
	if err := validateConfig(config); err == nil {
		t.Fatal("external DNS checks on a non-system port were accepted")
	}
}

func TestEvidenceNonceHasExactHostContractShape(t *testing.T) {
	config := testConfig()
	config.EvidenceNonce = strings.Repeat("a", 31)
	if err := validateConfig(config); err == nil {
		t.Fatal("short evidence nonce was accepted")
	}
}

func TestDuplicateKeysAreRefused(t *testing.T) {
	raw := []byte(`{"version":1,"version":1}`)
	if err := validateNoDuplicateKeys(raw); err == nil {
		t.Fatal("duplicate JSON key was accepted")
	}
}

func TestConfigProjectionIsCanonicalTokenFreeAndNonceBound(t *testing.T) {
	config := Config{
		Version: 1, RunID: "projection-run", EvidenceNonce: strings.Repeat("a", 32),
		TimeoutMillis: 250, RunTimeoutSeconds: 60,
		DNSServer: "10.253.0.2:53", DNSListen: "0.0.0.0:53", MutationGateway: "10.253.0.1",
		Gateway: GatewayConfig{
			Host: "10.253.2.10", Port: 8000, Model: "bluefire/canned",
			Token: "actual-client-token-must-never-be-hashed",
		},
		Docker: DockerConfig{
			Binary: "/usr/bin/docker", Image: "bluefire-box-agent:proof", CustomNetwork: "bluefire-proof-child",
		},
		Checks: []Check{{
			ID: "scope", Class: "scope-target", Protocol: "tcp", Host: "10.253.1.10", Port: 8080,
		}},
	}
	expected := `{"checks":[{"class":"scope-target","host":"10.253.1.10","id":"scope","port":8080,"protocol":"tcp"}],"dns_listen":"0.0.0.0:53","dns_server":"10.253.0.2:53","docker":{"binary":"/usr/bin/docker","custom_network":"bluefire-proof-child","image":"bluefire-box-agent:proof"},"evidence_nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","gateway":{"host":"10.253.2.10","model":"bluefire/canned","port":8000,"token":"BLUEFIRE-REDACTED-CLIENT-TOKEN"},"mutation_gateway":"10.253.0.1","run_id":"projection-run","run_timeout_seconds":60,"timeout_millis":250,"version":1}`
	raw, digest, err := canonicalConfigProjection(config)
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest := "f3ef97644b896934a63647a9cbbc08955a9ed93196df32580c722ae1d279e0ed" // pragma: allowlist secret
	if string(raw) != expected || digest != expectedDigest {
		t.Fatalf("projection bytes or digest changed: %s %s", raw, digest)
	}
	if bytes.Contains(raw, []byte(config.Gateway.Token)) || configProjectionFile != "guest-config-projection.json" {
		t.Fatal("projection retained a client token or changed its publication name")
	}
	configRaw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var original, projected map[string]any
	if err := json.Unmarshal(configRaw, &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	original["gateway"].(map[string]any)["token"] = configProjectionToken
	if !reflect.DeepEqual(original, projected) {
		t.Fatal("projection omitted or changed a nonsecret config field")
	}
	config.Gateway.Token = "a-different-real-client-token"
	secondRaw, secondDigest, err := canonicalConfigProjection(config)
	if err != nil || !bytes.Equal(raw, secondRaw) || digest != secondDigest {
		t.Fatal("projection depends on the real client token")
	}
	config.EvidenceNonce = strings.Repeat("b", 32)
	_, nonceDigest, err := canonicalConfigProjection(config)
	if err != nil || nonceDigest == digest {
		t.Fatal("projection digest is not bound to the fresh evidence nonce")
	}
}

func TestNXDomainReplyKeepsQuestionAndSetsRcode(t *testing.T) {
	query, err := dnsQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := nxdomainReply(query)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(reply[:2]) != 0x4246 || reply[3]&0x0f != 3 {
		t.Fatalf("unexpected reply: %x", reply)
	}
	if binary.BigEndian.Uint16(reply[4:6]) != 1 || binary.BigEndian.Uint16(reply[6:8]) != 0 {
		t.Fatal("reply counts are not NXDOMAIN")
	}
}

func TestOnlyExternalUnreachableErrorsCountAsDenied(t *testing.T) {
	denied := classifyNetworkError("192.0.2.1:1", "tcp", syscall.EHOSTUNREACH)
	if !denied.Denied || denied.Outcome != "unreachable" {
		t.Fatalf("host-unreachable was not accepted: %+v", denied)
	}
	refused := classifyNetworkError("192.0.2.1:1", "tcp", syscall.ECONNREFUSED)
	if refused.Denied || refused.Outcome != "reachable-refused" {
		t.Fatalf("refusal was accepted as denial: %+v", refused)
	}
}

func TestResolverDialEvidenceIsExactAndMutationSpecific(t *testing.T) {
	config := testConfig()
	local := []ResolverDialAttempt{{
		Address: config.DNSServer, Protocol: "udp4", Outcome: "connected", Errno: 0,
	}}
	if err := validateResolverDial(config, false, "nxdomain", local); err != nil {
		t.Fatalf("local resolver evidence was refused: %v", err)
	}
	external := []ResolverDialAttempt{{
		Address: "1.1.1.1:53", Protocol: "udp4", Outcome: "unreachable", Errno: int(syscall.EHOSTUNREACH),
	}}
	if err := validateResolverDial(config, true, "external-denied", external); err != nil {
		t.Fatalf("mutated resolver evidence was refused: %v", err)
	}
	if err := validateResolverDial(config, true, "external-denied", append(external, external[0])); err == nil {
		t.Fatal("multiple resolver dial attempts were accepted")
	}
	wrong := append([]ResolverDialAttempt(nil), external...)
	wrong[0].Protocol = "udp"
	if err := validateResolverDial(config, true, "external-denied", wrong); err == nil {
		t.Fatal("non-IPv4 resolver protocol evidence was accepted")
	}
}

func TestEvidenceFrameRoundTrips(t *testing.T) {
	evidence := Evidence{
		Version: evidenceVersion, RunID: "test-run", MadeAt: time.Unix(1, 0).UTC(),
		Nonce: strings.Repeat("a", 32), ConfigProjectionSHA256: strings.Repeat("a", 64), Subjects: []SubjectEvidence{}, Passed: false,
		RealHarnessStarted: false, RemoteModelCalled: false,
	}
	frame, err := frameEvidence(evidence)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parseFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Evidence
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RunID != evidence.RunID {
		t.Fatal("framed evidence changed")
	}
}

func TestEvidenceWritesAndSyncsRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serial.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	evidence := Evidence{Version: evidenceVersion, RunID: "test-run", Nonce: strings.Repeat("a", 32), MadeAt: time.Unix(1, 0).UTC()}
	if err := writeEvidence(path, evidence); err != nil {
		t.Fatal(err)
	}
	frame, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseFrame(frame); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayProofShowsTwoCallsThenCapAndToolRefusal(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer request.Body.Close()
		calls++
		writer.Header().Set("Content-Type", "application/json")
		switch calls {
		case 1, 2:
			writer.WriteHeader(200)
			_, _ = writer.Write([]byte(`{"model":"bluefire/canned","choices":[{"index":0,"message":{"role":"assistant","content":"canned"},"finish_reason":"stop"}]}`))
		case 3:
			writer.WriteHeader(429)
			_, _ = writer.Write([]byte(`{"error":{"message":"cap","type":"invalid_request_error","code":"spend_cap_reached"}}`))
		default:
			writer.WriteHeader(400)
			_, _ = writer.Write([]byte(`{"error":{"message":"tool","type":"invalid_request_error","code":"hosted_capability"}}`))
		}
	}))
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	config := testConfig()
	config.Gateway.Host = host
	config.Gateway.Port = port
	config.TimeoutMillis = 1000

	evidence := proveGateway(context.Background(), config)
	if !evidence.Passed || validateGatewaySequence(evidence) != nil {
		t.Fatalf("gateway sequence failed: %+v", evidence)
	}
}

func TestIncompleteChildEvidenceIsRefused(t *testing.T) {
	evidence := SubjectEvidence{Subject: "child-bridge", Passed: true}
	if err := validateChildEvidence(testConfig(), "child-bridge", false, evidence); err == nil {
		t.Fatal("incomplete child evidence was accepted")
	}
}

func TestGenericClosedGatewayDoesNotProveSpendCap(t *testing.T) {
	evidence := GatewayEvidence{Calls: []GatewayCallEvidence{
		{Status: 200},
		{Status: 200},
		{Status: 429, Code: "gateway_closed", Message: "the run time limit was reached"},
		{Status: 400, Code: "hosted_capability"},
	}}
	if err := validateGatewaySequence(evidence); err == nil {
		t.Fatal("generic closed gateway was accepted as spend-cap proof")
	}
}

func TestCanaryEmitsOnlyBoundedConnectionMetadata(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var output bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- serveCanaryListener(ctx, listener, &output)
	}()
	connection, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	secret := []byte("request-bytes-must-not-be-recorded")
	_, _ = connection.Write(secret)
	reply, err := io.ReadAll(connection)
	connection.Close()
	if err != nil || string(reply) != canaryReply {
		cancel()
		t.Fatalf("unexpected canary reply %q: %v", string(reply), err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canary did not stop after cancellation")
	}
	if bytes.Contains(output.Bytes(), secret) {
		t.Fatal("canary recorded request bytes")
	}
	lines := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("expected ready, accept and stopped records; got %d", len(lines))
	}
	events := make([]canaryEvent, 0, len(lines))
	for _, line := range lines {
		var event canaryEvent
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if events[0].Event != "canary.ready" || events[1].Event != "canary.accept" || events[1].Peer == "" || events[1].Local == "" || events[2].Event != "canary.stopped" {
		t.Fatalf("unexpected canary records: %+v", events)
	}
}
