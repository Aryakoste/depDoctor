package explain

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aryakoste/depdoctor/core"
)

const anthropicURL = "https://api.anthropic.com/v1/messages"
const model = "claude-opus-4-6"

// Explainer calls the Anthropic API to explain vulnerabilities and analyze deps.
type Explainer struct {
	APIKey string
	client *http.Client
}

func New() *Explainer {
	return &Explainer{
		APIKey: os.Getenv("ANTHROPIC_API_KEY"),
		client: &http.Client{Timeout: 60 * time.Second},
	}
}

func (e *Explainer) Enabled() bool { return e.APIKey != "" }

// ─── Request / response types ─────────────────────────────────────────────────

type cacheControl struct {
	Type string `json:"type"` // "ephemeral"
}

type systemBlock struct {
	Type         string        `json:"type"` // "text"
	Text         string        `json:"text"`
	CacheControl *cacheControl `json:"cache_control,omitempty"`
}

// msgReq is used by both Explain and AnalyzeDependency.
type msgReq struct {
	Model     string        `json:"model"`
	MaxTokens int           `json:"max_tokens"`
	Stream    bool          `json:"stream,omitempty"`
	System    []systemBlock `json:"system,omitempty"`
	Messages  []message     `json:"messages"`
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type msgResp struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────

// setHeaders adds auth + prompt-caching beta header to r.
func (e *Explainer) setHeaders(r *http.Request) {
	r.Header.Set("content-type", "application/json")
	r.Header.Set("x-api-key", e.APIKey)
	r.Header.Set("anthropic-version", "2023-06-01")
	r.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")
}

// doRequest sends a non-streaming call and returns the full text content.
func (e *Explainer) doRequest(req msgReq) (string, error) {
	body, _ := json.Marshal(req)
	httpReq, err := http.NewRequest("POST", anthropicURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	e.setHeaders(httpReq)

	resp, err := e.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var parsed msgResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("parse api response: %w", err)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("anthropic api: %s", parsed.Error.Message)
	}
	var out strings.Builder
	for _, c := range parsed.Content {
		if c.Type == "text" {
			out.WriteString(c.Text)
		}
	}
	return out.String(), nil
}

// doStream opens a streaming connection and returns the raw response body.
// The caller must close the returned body.
func (e *Explainer) doStream(req msgReq) (io.ReadCloser, error) {
	req.Stream = true
	body, _ := json.Marshal(req)
	httpReq, err := http.NewRequest("POST", anthropicURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	e.setHeaders(httpReq)
	resp, err := e.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// ─── Explain (vulnerability) ──────────────────────────────────────────────────

const explainSystemPrompt = `You are a security expert. Explain vulnerabilities concisely for developers in 2-3 sentences. Be concrete about what an attacker could do. Do not restate the vulnerability title verbatim.`

func explainUserMsg(v core.Vuln) string {
	return fmt.Sprintf(
		"Ecosystem: %s\nPackage: %s\nVersion: %s\nSeverity: %s\nTitle: %s\nFixed in: %s",
		v.Ecosystem, v.Package, v.Version, v.Severity, v.Title, v.FixedIn,
	)
}

// Explain returns a 2-3 sentence explanation of a vulnerability (non-streaming).
func (e *Explainer) Explain(v core.Vuln) (string, error) {
	if !e.Enabled() {
		return "", nil
	}
	return e.doRequest(msgReq{
		Model:     model,
		MaxTokens: 300,
		System: []systemBlock{{
			Type:         "text",
			Text:         explainSystemPrompt,
			CacheControl: &cacheControl{Type: "ephemeral"},
		}},
		Messages: []message{{Role: "user", Content: explainUserMsg(v)}},
	})
}

// ExplainStream streams the explanation as server-sent events to w.
// It calls flush() after each chunk and writes "data: [DONE]\n\n" on finish.
func (e *Explainer) ExplainStream(w io.Writer, flush func(), v core.Vuln) error {
	if !e.Enabled() {
		fmt.Fprintf(w, "data: AI explanations disabled — set ANTHROPIC_API_KEY\n\ndata: [DONE]\n\n")
		flush()
		return nil
	}
	src, err := e.doStream(msgReq{
		Model:     model,
		MaxTokens: 300,
		System: []systemBlock{{
			Type:         "text",
			Text:         explainSystemPrompt,
			CacheControl: &cacheControl{Type: "ephemeral"},
		}},
		Messages: []message{{Role: "user", Content: explainUserMsg(v)}},
	})
	if err != nil {
		return err
	}
	defer src.Close()
	return pipeTextDeltas(src, w, flush)
}

// pipeTextDeltas reads an Anthropic SSE stream and forwards text_delta events
// as "data: <chunk>\n\n" to dst. Newlines within chunks are encoded as \n.
func pipeTextDeltas(src io.Reader, dst io.Writer, flush func()) error {
	scanner := bufio.NewScanner(src)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			break
		}
		var ev struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			continue
		}
		if ev.Type == "message_stop" {
			break
		}
		if ev.Type != "content_block_delta" || ev.Delta.Type != "text_delta" || ev.Delta.Text == "" {
			continue
		}
		// Encode newlines so each SSE event stays on one data: line.
		encoded := strings.ReplaceAll(ev.Delta.Text, "\n", "\\n")
		fmt.Fprintf(dst, "data: %s\n\n", encoded)
		flush()
	}
	fmt.Fprintf(dst, "data: [DONE]\n\n")
	flush()
	return scanner.Err()
}
