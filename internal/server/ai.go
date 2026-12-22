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

// AI est un modèle de langage servi par llama.cpp, ou par tout serveur qui
// parle le même protocole (celui d'OpenAI).
type AI struct {
	url, model, key string
	wait            time.Duration
	client          *http.Client
}

// NewAI prépare l'accès au modèle, sans le contacter. Sans adresse, il n'y a
// pas d'IA et le résultat est nil.
func NewAI(addr, model, key string, wait time.Duration) (*AI, error) {
	if addr = strings.TrimSpace(addr); addr == "" {
		return nil, nil
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("adresse invalide, il faut par exemple http://127.0.0.1:8080")
	}
	if wait <= 0 {
		return nil, errors.New("BN_AI_TIMEOUT doit être positif")
	}
	p := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/chat/completions")
	if !strings.HasSuffix(p, "/v1") {
		p += "/v1"
	}
	u.Path, u.RawQuery, u.Fragment = p+"/chat/completions", "", ""
	return &AI{url: u.String(), model: strings.TrimSpace(model), key: key, wait: wait,
		// Ni relais ni redirection : les commandes ne vont qu'à l'adresse choisie.
		client: &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// name est le nom à afficher ; vide s'il n'y a pas d'IA.
func (a *AI) name() string {
	switch {
	case a == nil:
		return ""
	case a.model == "":
		return "modèle local"
	}
	return a.model
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ask pose une question et range dans out la réponse, un objet JSON conforme
// au schéma. Le texte de la réponse est renvoyé aussi.
func (a *AI) ask(ctx context.Context, msgs []message, schema map[string]any, out any) (string, error) {
	req := map[string]any{"messages": msgs, "temperature": 0.2, "max_tokens": 8192, "stream": false,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "regle", "strict": true, "schema": schema}},
		// Qwen et d'autres raisonnent longuement avant de répondre, sauf demande contraire.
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
		return "", fmt.Errorf("le modèle est injoignable (%w). Vérifiez que llama.cpp est démarré et que BN_AI_URL est juste", err)
	}
	defer resp.Body.Close()
	if b, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20)); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("réponse du modèle interrompue : %w", err)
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
		return "", errors.New("llama.cpp demande une clé : renseignez BN_AI_KEY")
	case resp.StatusCode == http.StatusServiceUnavailable:
		return "", errors.New("llama.cpp charge encore le modèle, réessayez dans un instant")
	case resp.StatusCode != http.StatusOK:
		why := in.Error.Message
		if why == "" {
			why = "vérifiez BN_AI_URL"
		}
		return "", fmt.Errorf("llama.cpp a répondu « %s » : %s", resp.Status, cut(why, 500))
	case bad != nil || len(in.Choices) == 0:
		return "", errors.New("réponse illisible : BN_AI_URL ne mène pas à un serveur llama.cpp")
	}
	c := in.Choices[0]
	if c.FinishReason == "length" {
		return "", errors.New("le modèle s'est arrêté avant la fin de sa réponse, faute de place : augmentez son contexte (option -c de llama.cpp)")
	}
	// Un modèle qui raisonne quand même, ou qui emballe sa réponse.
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

var errBadAnswer = errors.New("le modèle n'a pas répondu dans la forme demandée : réessayez, ou essayez un autre modèle")

// cut raccourcit un texte à n caractères.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
