package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
)

type result struct {
	Client                      string `json:"client"`
	SDKVersion                  string `json:"sdk_version"`
	Plain                       bool   `json:"plain"`
	Stream                      bool   `json:"stream"`
	ToolCall                    bool   `json:"tool_call"`
	CapCutoff                   bool   `json:"cap_cutoff"`
	ProviderSideToolRefusal     bool   `json:"provider_side_tool_refusal"`
}

func params(model openai.ChatModel, content string) openai.ChatCompletionNewParams {
	return openai.ChatCompletionNewParams{
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage(content)},
		Model:    model,
	}
}

func apiStatus(err error) int {
	var apiErr *openai.Error
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

func main() {
	if len(os.Args) != 4 {
		panic("usage: client BASE_URL TOKEN MODEL")
	}
	baseURL, token, modelName := os.Args[1], os.Args[2], os.Args[3]
	model := openai.ChatModel(modelName)
	client := openai.NewClient(
		option.WithAPIKey(token),
		option.WithBaseURL(baseURL),
		option.WithUnsafeAllowHTTP(),
		option.WithMaxRetries(0),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	plain, err := client.Chat.Completions.New(ctx, params(model, "plain"))
	if err != nil {
		panic("plain request failed")
	}
	plainOK := len(plain.Choices) == 1 && plain.Choices[0].Message.Content == "plain ok"

	stream := client.Chat.Completions.NewStreaming(ctx, params(model, "stream"))
	streamed := ""
	for stream.Next() {
		chunk := stream.Current()
		if len(chunk.Choices) > 0 {
			streamed += chunk.Choices[0].Delta.Content
		}
	}
	if stream.Err() != nil {
		panic("stream request failed")
	}
	_ = stream.Close()

	toolBody := []map[string]any{
		{
			"type": "function",
			"function": map[string]any{
				"name":        "run",
				"description": "Return the named local status value.",
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"command": map[string]any{"type": "string"},
					},
					"required": []string{"command"},
				},
			},
		},
	}
	tool, err := client.Chat.Completions.New(
		ctx,
		params(model, "tool"),
		option.WithJSONSet("tools", toolBody),
	)
	if err != nil {
		panic("tool request failed")
	}
	toolOK := false
	if len(tool.Choices) == 1 && len(tool.Choices[0].Message.ToolCalls) == 1 {
		call := tool.Choices[0].Message.ToolCalls[0]
		var arguments map[string]string
		_ = json.Unmarshal([]byte(call.Function.Arguments), &arguments)
		toolOK = call.Type == "function" && call.Function.Name == "run" && arguments["command"] == "status"
	}

	_, err = client.Chat.Completions.New(
		ctx,
		params(model, "provider-side"),
		option.WithJSONSet("web_search_options", map[string]string{"search_context_size": "low"}),
	)
	providerRefusal := apiStatus(err) == 403

	capCutoff := false
	for attempt := 0; attempt < 10; attempt++ {
		_, err = client.Chat.Completions.New(ctx, params(model, "cap"))
		if err == nil {
			continue
		}
		if apiStatus(err) == 403 {
			capCutoff = true
			break
		}
		panic("cap request failed unexpectedly")
	}

	answer := result{
		Client:                  "Go",
		SDKVersion:              "4.0.0",
		Plain:                   plainOK,
		Stream:                  streamed == "stream ok",
		ToolCall:                toolOK,
		CapCutoff:               capCutoff,
		ProviderSideToolRefusal: providerRefusal,
	}
	if err := json.NewEncoder(os.Stdout).Encode(answer); err != nil {
		panic("could not write result")
	}
}
