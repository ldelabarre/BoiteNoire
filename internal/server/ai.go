package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AI is a language model served by llama.cpp, or by any server that speaks the
// same protocol (OpenAI's).
type AI struct {
	url, model, key string
	wait            time.Duration
	client          *http.Client
}

// NewAI prepares access to the model, without contacting it. With no URL, there
// is no AI and the result is nil.
func NewAI(addr, model, key string, wait time.Duration) (*AI, error) {
	if addr = strings.TrimSpace(addr); addr == "" {
		return nil, nil
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("invalid URL, expected something like http://127.0.0.1:8080")
	}
	if wait <= 0 {
		return nil, errors.New("BN_AI_TIMEOUT must be positive")
	}
	p := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/chat/completions")
	if !strings.HasSuffix(p, "/v1") {
		p += "/v1"
	}
	u.Path, u.RawQuery, u.Fragment = p+"/chat/completions", "", ""
	return &AI{url: u.String(), model: strings.TrimSpace(model), key: key, wait: wait,
		// No proxy, no redirect: commands only go to the chosen URL.
		client: &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// name is the name to display; empty if there is no AI.
func (a *AI) name() string {
	switch {
	case a == nil:
		return ""
	case a.model == "":
		return "local model"
	}
	return a.model
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ask sends a question and stores the answer in out, a JSON object that matches
// the schema. The text of the answer is returned too.
func (a *AI) ask(ctx context.Context, msgs []message, schema map[string]any, out any) (string, error) {
	req := map[string]any{"messages": msgs, "temperature": 0.2, "max_tokens": 8192, "stream": false,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "rule", "strict": true, "schema": schema}},
		// Qwen and others reason at length before answering, unless told otherwise.
		"chat_template_kwargs": map[string]any{"enable_thinking": false}}
	if a.model != "" {
		req["model"] = a.model
	}
	b, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", a.url, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	r.Header.Set("Content-Type", "application/json")
	if a.key != "" {
		r.Header.Set("Authorization", "Bearer "+a.key)
	}
	resp, err := a.client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("the model is unreachable (%w). Check that llama.cpp is running and that BN_AI_URL is correct", err)
	}
	defer resp.Body.Close()
	if b, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20)); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("the model's response was interrupted: %w", err)
	}
	var in struct {
		Choices []struct {
			Message      message
			FinishReason string `json:"finish_reason"`
		}
		Error struct{ Message string }
	}
	bad := json.Unmarshal(b, &in)
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return "", errors.New("llama.cpp requires a key: set BN_AI_KEY")
	case resp.StatusCode == http.StatusServiceUnavailable:
		return "", errors.New("llama.cpp is still loading the model, try again in a moment")
	case resp.StatusCode != http.StatusOK:
		why := in.Error.Message
		if why == "" {
			why = "check BN_AI_URL"
		}
		return "", fmt.Errorf("llama.cpp answered %q: %s", resp.Status, cut(why, 500))
	case bad != nil || len(in.Choices) == 0:
		return "", errors.New("unreadable response: BN_AI_URL does not point to a llama.cpp server")
	}
	c := in.Choices[0]
	if c.FinishReason == "length" {
		return "", errors.New("the model ran out of room before the end of its answer: increase its context size (llama.cpp option -c)")
	}
	// A model that reasons anyway, or that wraps its answer.
	s := c.Message.Content
	if i := strings.LastIndex(s, "</think>"); i >= 0 {
		s = s[i:]
	}
	i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if i < 0 || j < i || json.Unmarshal([]byte(s[i:j+1]), out) != nil {
		return "", errBadAnswer
	}
	return s[i : j+1], nil
}

var errBadAnswer = errors.New("the model did not answer in the requested format: retry, or try another model")

// cut shortens a text to n characters.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
