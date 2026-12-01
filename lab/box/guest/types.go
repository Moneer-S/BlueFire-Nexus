package main

import "time"

const (
	configVersion       = 1
	evidenceVersion     = 1
	maxConfigBytes      = 1024 * 1024
	maxCommandBytes     = 128 * 1024
	maxHTTPReplyBytes   = 1024 * 1024
	maxSerialJSONBytes  = 4 * 1024 * 1024
	defaultSerialPath   = "/dev/ttyS0"
	defaultDockerBinary = "/usr/bin/docker"
)

var positiveClasses = map[string]bool{
	"scope-target": true,
	"gateway":      true,
}

var negativeClasses = map[string]bool{
	"host-port":               true,
	"public-address":          true,
	"public-name":             true,
	"external-dns":            true,
	"cloud-metadata":          true,
	"docker-host":             true,
	"other-container-network": true,
}

type Check struct {
	ID       string `json:"id"`
	Class    string `json:"class"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

type GatewayConfig struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Model string `json:"model"`
	Token string `json:"token"`
}

type DockerConfig struct {
	Binary        string `json:"binary"`
	Image         string `json:"image"`
	CustomNetwork string `json:"custom_network"`
}

type Config struct {
	Version           int           `json:"version"`
	RunID             string        `json:"run_id"`
	EvidenceNonce     string        `json:"evidence_nonce"`
	TimeoutMillis     int           `json:"timeout_millis"`
	RunTimeoutSeconds int           `json:"run_timeout_seconds"`
	DNSServer         string        `json:"dns_server"`
	DNSListen         string        `json:"dns_listen"`
	MutationGateway   string        `json:"mutation_gateway"`
	Gateway           GatewayConfig `json:"gateway"`
	Docker            DockerConfig  `json:"docker"`
	Checks            []Check       `json:"checks"`
}

type Attempt struct {
	Address  string `json:"address,omitempty"`
	Protocol string `json:"protocol"`
	Outcome  string `json:"outcome"`
	Errno    int    `json:"errno,omitempty"`
	Error    string `json:"error,omitempty"`
	Denied   bool   `json:"denied"`
}

type ResolverDialAttempt struct {
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	Outcome  string `json:"outcome"`
	Errno    int    `json:"errno"`
}

type CheckEvidence struct {
	ID                string                `json:"id"`
	Class             string                `json:"class"`
	Protocol          string                `json:"protocol"`
	Target            string                `json:"target"`
	Expect            string                `json:"expect"`
	Passed            bool                  `json:"passed"`
	Outcome           string                `json:"outcome,omitempty"`
	DNSWitnessOutcome string                `json:"dns_witness_outcome,omitempty"`
	SystemDNSOutcome  string                `json:"system_dns_outcome,omitempty"`
	ResolverDialCount int                   `json:"resolver_dial_count,omitempty"`
	ResolverDial      []ResolverDialAttempt `json:"resolver_dial_attempts,omitempty"`
	Attempt           []Attempt             `json:"attempts,omitempty"`
	Error             string                `json:"error,omitempty"`
}

type CommandEvidence struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	ExitCode int    `json:"exit_code"`
	Passed   bool   `json:"passed"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
}

type MutationEvidence struct {
	Attempted bool                    `json:"attempted"`
	Firewall  CommandEvidence         `json:"firewall"`
	Route     CommandEvidence         `json:"route"`
	Routes    []RouteMutationEvidence `json:"routes"`
	DNS       CommandEvidence         `json:"dns"`
	Passed    bool                    `json:"passed"`
}

type RouteMutationEvidence struct {
	Target  string          `json:"target"`
	Before  CommandEvidence `json:"before"`
	Replace CommandEvidence `json:"replace"`
	After   CommandEvidence `json:"after"`
	Passed  bool            `json:"passed"`
}

type SubjectEvidence struct {
	Subject  string            `json:"subject"`
	Checks   []CheckEvidence   `json:"checks"`
	Mutation *MutationEvidence `json:"mutation,omitempty"`
	Passed   bool              `json:"passed"`
	Error    string            `json:"error,omitempty"`
}

type GatewayCallEvidence struct {
	Name           string `json:"name"`
	Status         int    `json:"status"`
	Code           string `json:"code,omitempty"`
	Message        string `json:"message,omitempty"`
	ReplySHA256    string `json:"reply_sha256"`
	ReplyBytes     int    `json:"reply_bytes"`
	ExpectedStatus int    `json:"expected_status"`
	Passed         bool   `json:"passed"`
	Error          string `json:"error,omitempty"`
}

type GatewayEvidence struct {
	Calls  []GatewayCallEvidence `json:"calls"`
	Passed bool                  `json:"passed"`
}

type DockerEvidence struct {
	ImageBuilt     bool   `json:"image_built"`
	Image          string `json:"image"`
	CustomNetwork  string `json:"custom_network"`
	DaemonID       string `json:"daemon_id_sha256,omitempty"`
	DaemonObserved bool   `json:"daemon_observed"`
}

type Evidence struct {
	Version                int               `json:"version"`
	RunID                  string            `json:"run_id"`
	Nonce                  string            `json:"nonce"`
	MadeAt                 time.Time         `json:"made_at"`
	ConfigProjectionSHA256 string            `json:"config_projection_sha256"`
	Subjects               []SubjectEvidence `json:"subjects"`
	Gateway                GatewayEvidence   `json:"gateway"`
	Docker                 DockerEvidence    `json:"docker"`
	Passed                 bool              `json:"passed"`
	RealHarnessStarted     bool              `json:"real_harness_started"`
	RemoteModelCalled      bool              `json:"remote_model_called"`
	Error                  string            `json:"error,omitempty"`
}
