package decision

import (
	"encoding/json"
	"math"
)

func addTokens(total *int, extra int) bool {
	if extra < 0 || *total < 0 || *total > math.MaxInt-extra {
		return false
	}
	*total += extra
	return true
}

// Keep provider metadata out of the generated answer and vice versa.
type generation struct {
	model, content string
	usage          Usage
}

type chatMessage struct {
	Role         string            `json:"role"`
	Content      string            `json:"content"`
	Refusal      *string           `json:"refusal"`
	ToolCalls    []json.RawMessage `json:"tool_calls"`
	FunctionCall *json.RawMessage  `json:"function_call"`
}

func (m chatMessage) valid() bool {
	return (m.Role == "" || m.Role == "assistant") && m.Refusal == nil && len(m.ToolCalls) == 0 && m.FunctionCall == nil
}

type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Gemini Part data is a union. Reject non-text alternatives during decoding,
// even on thought parts, without copying the payload or rejecting new metadata.
type unsupportedGeminiData struct{}

func (unsupportedGeminiData) UnmarshalJSON([]byte) error { return ErrInvalidResponse }

type geminiPart struct {
	InlineData          unsupportedGeminiData `json:"inlineData"`
	FileData            unsupportedGeminiData `json:"fileData"`
	FunctionCall        unsupportedGeminiData `json:"functionCall"`
	FunctionResponse    unsupportedGeminiData `json:"functionResponse"`
	ToolCall            unsupportedGeminiData `json:"toolCall"`
	ToolResponse        unsupportedGeminiData `json:"toolResponse"`
	ExecutableCode      unsupportedGeminiData `json:"executableCode"`
	CodeExecutionResult unsupportedGeminiData `json:"codeExecutionResult"`
	Text                string                `json:"text"`
	Thought             bool                  `json:"thought"`
}

func extractGeneration(protocol string, raw []byte) (generation, error) {
	switch protocol {
	case "openai-chat":
		var reply struct {
			Model   string           `json:"model"`
			Error   *json.RawMessage `json:"error"`
			Choices []struct {
				FinishReason string      `json:"finish_reason"`
				Message      chatMessage `json:"message"`
			} `json:"choices"`
			Usage struct {
				Prompt     *int `json:"prompt_tokens"`
				Completion *int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.Error != nil || len(reply.Choices) != 1 {
			return generation{}, ErrInvalidResponse
		}
		c := reply.Choices[0]
		if c.FinishReason == "length" {
			return generation{}, ErrIncomplete
		}
		if c.FinishReason != "stop" || !c.Message.valid() {
			return generation{}, ErrInvalidResponse
		}
		return generation{reply.Model, c.Message.Content, wireUsage{reply.Usage.Prompt, reply.Usage.Completion}.counts()}, nil

	case "openai-responses":
		var reply struct {
			Model             string           `json:"model"`
			Error             *json.RawMessage `json:"error"`
			Status            string           `json:"status"`
			IncompleteDetails *json.RawMessage `json:"incomplete_details"`
			Output            []struct {
				Type    string          `json:"type"`
				Role    string          `json:"role"`
				Status  json.RawMessage `json:"status"`
				Content []textBlock     `json:"content"`
			} `json:"output"`
			Usage wireUsage `json:"usage"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.Error != nil {
			return generation{}, ErrInvalidResponse
		}
		if reply.Status == "incomplete" || reply.IncompleteDetails != nil {
			return generation{}, ErrIncomplete
		}
		if reply.Status != "completed" {
			return generation{}, ErrInvalidResponse
		}
		var text string
		for _, item := range reply.Output {
			// A completed envelope must not hide an unfinished reasoning item.
			// An omitted status is allowed, an explicit null or empty one is not.
			if item.Status != nil {
				var status string
				if json.Unmarshal(item.Status, &status) != nil {
					return generation{}, ErrInvalidResponse
				}
				switch status {
				case "completed":
				case "incomplete":
					return generation{}, ErrIncomplete
				default:
					return generation{}, ErrInvalidResponse
				}
			}
			if item.Type == "reasoning" {
				continue
			}
			if item.Type != "message" || item.Role != "" && item.Role != "assistant" ||
				len(item.Content) != 1 || item.Content[0].Type != "output_text" || item.Content[0].Text == "" || text != "" {
				return generation{}, ErrInvalidResponse
			}
			text = item.Content[0].Text
		}
		return generation{reply.Model, text, reply.Usage.counts()}, nil

	case "ollama":
		var reply struct {
			Model      string           `json:"model"`
			Error      *json.RawMessage `json:"error"`
			Done       bool             `json:"done"`
			Reason     string           `json:"done_reason"`
			Message    chatMessage      `json:"message"`
			Prompt     *int             `json:"prompt_eval_count"`
			Completion *int             `json:"eval_count"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.Error != nil {
			return generation{}, ErrInvalidResponse
		}
		if !reply.Done || reply.Reason == "length" {
			return generation{}, ErrIncomplete
		}
		if reply.Reason != "stop" || !reply.Message.valid() {
			return generation{}, ErrInvalidResponse
		}
		return generation{reply.Model, reply.Message.Content, wireUsage{reply.Prompt, reply.Completion}.counts()}, nil

	case "anthropic":
		var reply struct {
			Model      string           `json:"model"`
			Error      *json.RawMessage `json:"error"`
			Role       string           `json:"role"`
			StopReason string           `json:"stop_reason"`
			Content    []textBlock      `json:"content"`
			Usage      struct {
				wireUsage
				CacheCreation int `json:"cache_creation_input_tokens"`
				CacheRead     int `json:"cache_read_input_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.Error != nil || reply.Role != "" && reply.Role != "assistant" {
			return generation{}, ErrInvalidResponse
		}
		if reply.StopReason == "max_tokens" || reply.StopReason == "model_context_window_exceeded" {
			return generation{}, ErrIncomplete
		}
		if reply.StopReason != "end_turn" {
			return generation{}, ErrInvalidResponse
		}
		var text string
		for _, part := range reply.Content {
			if part.Type == "thinking" || part.Type == "redacted_thinking" {
				continue
			}
			if part.Type != "text" || part.Text == "" || text != "" {
				return generation{}, ErrInvalidResponse
			}
			text = part.Text
		}
		usage := reply.Usage.counts()
		if !addTokens(&usage.InputTokens, reply.Usage.CacheCreation) || !addTokens(&usage.InputTokens, reply.Usage.CacheRead) {
			return generation{}, ErrInvalidResponse
		}
		return generation{reply.Model, text, usage}, nil

	case "gemini":
		var reply struct {
			Model          string           `json:"modelVersion"`
			Error          *json.RawMessage `json:"error"`
			PromptFeedback struct {
				BlockReason string `json:"blockReason"`
			} `json:"promptFeedback"`
			Candidates []struct {
				FinishReason string `json:"finishReason"`
				Content      struct {
					Role  string       `json:"role"`
					Parts []geminiPart `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			Usage struct {
				Prompt     *int `json:"promptTokenCount"`
				Completion *int `json:"candidatesTokenCount"`
				Thoughts   int  `json:"thoughtsTokenCount"`
			} `json:"usageMetadata"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.Error != nil || reply.PromptFeedback.BlockReason != "" || len(reply.Candidates) != 1 {
			return generation{}, ErrInvalidResponse
		}
		c := reply.Candidates[0]
		if c.FinishReason == "MAX_TOKENS" {
			return generation{}, ErrIncomplete
		}
		if c.FinishReason != "STOP" || c.Content.Role != "" && c.Content.Role != "model" {
			return generation{}, ErrInvalidResponse
		}
		var text string
		for _, part := range c.Content.Parts {
			if part.Text == "" {
				return generation{}, ErrInvalidResponse
			}
			if part.Thought {
				continue
			}
			if text != "" {
				return generation{}, ErrInvalidResponse
			}
			text = part.Text
		}
		usage := wireUsage{reply.Usage.Prompt, reply.Usage.Completion}.counts()
		if !addTokens(&usage.OutputTokens, reply.Usage.Thoughts) {
			return generation{}, ErrInvalidResponse
		}
		return generation{reply.Model, text, usage}, nil
	default:
		return generation{}, ErrUnsupported
	}
}
