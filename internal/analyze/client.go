package analyze

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/felicabrera/tamiz/schemas"
)

// maxResponse bounds what is read from the model server.
const maxResponse = 4 << 20

// Client calls an OpenAI-compatible chat completions endpoint.
type Client struct {
	URL       string // base URL, for example http://127.0.0.1:8080/v1
	Model     string
	APIKey    string
	MaxTokens int
	HTTP      *http.Client
}

// NewHTTPClient returns a client that does not follow redirects: the prompt
// holds log contents and must only reach the endpoint the operator named.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// IsLocal reports whether a base URL points at this machine.
func IsLocal(base string) (bool, error) {
	u, err := url.Parse(base)
	if err != nil {
		return false, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return false, fmt.Errorf("endpoint %q: want an http or https URL", base)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true, nil
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback(), nil
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Chat sends one system and one user message and returns the answer text.
func (c *Client) Chat(ctx context.Context, system, user string) (string, error) {
	schema, err := schemas.Raw(schemas.Exclusion)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{
		"model":       c.Model,
		"messages":    []message{{"system", system}, {"user", user}},
		"temperature": 0,
		"max_tokens":  c.MaxTokens,
		"response_format": map[string]any{
			"type":        "json_schema",
			"json_schema": map[string]any{"name": "tamiz_exclusion", "schema": json.RawMessage(schema)},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("model server: %s: %s", resp.Status, firstRunes(strings.TrimSpace(string(b)), 300))
	}
	var out struct {
		Choices []struct {
			Message      message `json:"message"`
			FinishReason string  `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", fmt.Errorf("model server: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("model server: the response has no choices")
	}
	if out.Choices[0].FinishReason == "length" {
		return "", fmt.Errorf("the answer was cut at %d tokens", c.MaxTokens)
	}
	return out.Choices[0].Message.Content, nil
}
