package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
)

type result struct {
	Client                  string `json:"client"`
	SDKVersion              string `json:"sdk_version"`
	Plain                   bool   `json:"plain"`
	Stream                  bool   `json:"stream"`
	ToolCall                bool   `json:"tool_call"`
	SecondTurn              bool   `json:"second_turn"`
	CapCutoff               bool   `json:"cap_cutoff"`
	ProviderSideToolRefusal bool   `json:"provider_side_tool_refusal"`
}

// The run tool, written with the client's own types as its README's tool-calling example writes one.
var tools = []openai.ChatCompletionToolUnionParam{
	openai.ChatCompletionFunctionTool(openai.FunctionDefinitionParam{
		Name:        "run",
		Description: openai.String("Return the named local status value."),
		Parameters: openai.FunctionParameters{
			"type":       "object",
			"properties": map[string]any{"command": map[string]string{"type": "string"}},
			"required":   []string{"command"},
		},
	}),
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

// The version of the client this program was built with, as the Go toolchain recorded it.
func sdkVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/openai/openai-go/v4" {
				return strings.TrimPrefix(dependency.Version, "v")
			}
		}
	}
	return "unknown"
}

func report(value any) {
	if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
		panic("could not write result")
	}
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
	if err != nil && apiStatus(err) == 0 {
		// No answer at all: the client did not send the request, or could not. Its own words say which.
		report(map[string]string{"client": "Go", "sdk_version": sdkVersion(), "refused": err.Error()})
		return
	}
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

	toolParams := params(model, "tool")
	toolParams.Tools = tools
	tool, err := client.Chat.Completions.New(ctx, toolParams)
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

	// The second turn of a tool call, as the client's README example writes it: the reply's message goes
	// back through ToParam, then the tool's result.
	turn := params(model, "second turn")
	turn.Tools = tools
	first, err := client.Chat.Completions.New(ctx, turn)
	if err != nil || len(first.Choices) != 1 {
		panic("first turn of the tool call failed")
	}
	turn.Messages = append(turn.Messages, first.Choices[0].Message.ToParam())
	for _, call := range first.Choices[0].Message.ToolCalls {
		turn.Messages = append(turn.Messages, openai.ToolMessage("status ok", call.ID))
	}
	second, err := client.Chat.Completions.New(ctx, turn)
	if err != nil {
		panic("second turn of the tool call failed")
	}
	secondTurnOK := len(turn.Messages) == 3 && len(second.Choices) == 1 &&
		second.Choices[0].Message.Content == "second turn ok"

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

	report(result{
		Client:                  "Go",
		SDKVersion:              sdkVersion(),
		Plain:                   plainOK,
		Stream:                  streamed == "stream ok",
		ToolCall:                toolOK,
		SecondTurn:              secondTurnOK,
		CapCutoff:               capCutoff,
		ProviderSideToolRefusal: providerRefusal,
	})
}
