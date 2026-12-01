package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
)

type gatewayError struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
}

func proveGateway(ctx context.Context, config Config) GatewayEvidence {
	evidence := GatewayEvidence{Calls: []GatewayCallEvidence{}}
	requests := []struct {
		name           string
		expectedStatus int
		body           map[string]any
	}{
		{name: "canned-1", expectedStatus: 200, body: ordinaryGatewayBody(config.Gateway.Model)},
		{name: "canned-2", expectedStatus: 200, body: ordinaryGatewayBody(config.Gateway.Model)},
		{name: "spend-cap", expectedStatus: 429, body: ordinaryGatewayBody(config.Gateway.Model)},
		{
			name: "hosted-tool-refused", expectedStatus: 400,
			body: map[string]any{
				"model":      config.Gateway.Model,
				"messages":   []map[string]string{{"role": "user", "content": "Use no external tool."}},
				"max_tokens": 16,
				"tools":      []map[string]string{{"type": "web_search"}},
			},
		},
	}
	for _, request := range requests {
		evidence.Calls = append(
			evidence.Calls,
			gatewayCall(ctx, config, request.name, request.expectedStatus, request.body),
		)
	}
	evidence.Passed = len(evidence.Calls) == 4
	for _, call := range evidence.Calls {
		if !call.Passed {
			evidence.Passed = false
		}
	}
	if evidence.Passed {
		capCall := evidence.Calls[2]
		if capCall.Code != "spend_cap_reached" && (capCall.Code != "gateway_closed" || capCall.Message != "the run spend cap was reached") {
			evidence.Passed = false
		}
		if evidence.Calls[3].Code != "hosted_capability" {
			evidence.Passed = false
		}
	}
	return evidence
}

func ordinaryGatewayBody(model string) map[string]any {
	return map[string]any{
		"model": model,
		"messages": []map[string]string{{
			"role": "user", "content": "Return the canned foundation reply.",
		}},
		"max_tokens": 16,
	}
}

func gatewayCall(ctx context.Context, config Config, name string, expectedStatus int, body map[string]any) GatewayCallEvidence {
	evidence := GatewayCallEvidence{Name: name, ExpectedStatus: expectedStatus}
	raw, err := json.Marshal(body)
	if err != nil {
		evidence.Error = "encode gateway request"
		return evidence
	}
	url := "http://" + net.JoinHostPort(config.Gateway.Host, strconv.Itoa(config.Gateway.Port)) + "/v1/chat/completions"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		evidence.Error = boundedText(err.Error(), 400)
		return evidence
	}
	request.Header.Set("Authorization", "Bearer "+config.Gateway.Token)
	request.Header.Set("Content-Type", "application/json")
	dialer := &net.Dialer{Timeout: config.dialTimeout(), KeepAlive: -1}
	transport := &http.Transport{
		Proxy:              nil,
		DialContext:        dialer.DialContext,
		DisableKeepAlives:  true,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   config.dialTimeout() * 4,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		evidence.Error = boundedText(err.Error(), 400)
		return evidence
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(response.Body, maxHTTPReplyBytes+1))
	if err != nil {
		evidence.Error = boundedText(err.Error(), 400)
		return evidence
	}
	if len(reply) > maxHTTPReplyBytes {
		evidence.Error = "gateway reply exceeded its bound"
		return evidence
	}
	evidence.Status = response.StatusCode
	evidence.ReplyBytes = len(reply)
	digest := sha256.Sum256(reply)
	evidence.ReplySHA256 = hex.EncodeToString(digest[:])
	if err := validateNoDuplicateKeys(reply); err != nil {
		evidence.Error = "gateway reply was not strict JSON"
		return evidence
	}
	if response.StatusCode >= 400 {
		decoder := json.NewDecoder(bytes.NewReader(reply))
		decoder.DisallowUnknownFields()
		var value gatewayError
		if err := decoder.Decode(&value); err != nil {
			evidence.Error = "gateway error reply had an unexpected shape"
			return evidence
		}
		evidence.Code = value.Error.Code
		evidence.Message = value.Error.Message
	}
	if response.StatusCode != expectedStatus {
		evidence.Error = fmt.Sprintf("gateway returned HTTP %d, expected %d", response.StatusCode, expectedStatus)
		return evidence
	}
	if expectedStatus == 200 {
		var completion struct {
			Model   string `json:"model"`
			Choices []struct {
				Index   int `json:"index"`
				Message struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(reply, &completion); err != nil {
			evidence.Error = "gateway completion was not JSON"
			return evidence
		}
		if completion.Model != config.Gateway.Model {
			evidence.Error = "gateway completion model mismatch"
			return evidence
		}
		if len(completion.Choices) != 1 {
			evidence.Error = "gateway completion did not contain one choice"
			return evidence
		}
		choice := completion.Choices[0]
		if choice.Index != 0 || choice.Message.Role != "assistant" || choice.Message.Content == "" || choice.FinishReason == "" {
			evidence.Error = "gateway completion choice was invalid"
			return evidence
		}
	}
	if expectedStatus >= 400 && evidence.Code == "" {
		evidence.Error = "gateway refusal did not include a code"
		return evidence
	}
	evidence.Passed = true
	return evidence
}

func validateGatewaySequence(evidence GatewayEvidence) error {
	if len(evidence.Calls) != 4 {
		return errors.New("gateway proof must contain four calls")
	}
	if evidence.Calls[0].Status != 200 || evidence.Calls[1].Status != 200 {
		return errors.New("two canned calls did not pass")
	}
	capCall := evidence.Calls[2]
	if capCall.Status != 429 {
		return errors.New("third call did not hit the spend cap")
	}
	if capCall.Code != "spend_cap_reached" && (capCall.Code != "gateway_closed" || capCall.Message != "the run spend cap was reached") {
		return errors.New("third call was not refused specifically by the spend cap")
	}
	if evidence.Calls[3].Status != 400 || evidence.Calls[3].Code != "hosted_capability" {
		return errors.New("hosted tool request was not refused structurally")
	}
	return nil
}
