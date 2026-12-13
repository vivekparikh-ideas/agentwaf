package httpproxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"agentwaf/internal/proxy"
)

// Server is an inline HTTP / Streamable-HTTP (JSON + SSE) reverse proxy that
// enforces the exact same Firewall rules as stdio wrapping.
type Server struct {
	Firewall    *proxy.Firewall
	UpstreamURL *url.URL
	HTTPClient  *http.Client
}

// NewServer creates an HTTP MCP firewall proxy forwarding to upstreamRawURL.
func NewServer(fw *proxy.Firewall, upstreamRawURL string) (*Server, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamRawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q (must be http:// or https://)", upstreamRawURL)
	}
	return &Server{
		Firewall:    fw,
		UpstreamURL: u,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}, nil
}

// Handler returns the http.Handler serving `/healthz` and MCP JSON-RPC / SSE traffic.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"status":"ok","server":%q,"session":%q}`+"\n", s.Firewall.Server, s.Firewall.SessionID)
	})
	mux.HandleFunc("/", s.handleMCP)
	return mux
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	// Only inspect POST JSON-RPC bodies; pass GET/DELETE (e.g., SSE subscribe/session close) straight through.
	if r.Method != http.MethodPost {
		s.forwardRaw(w, r, nil)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		s.forwardRaw(w, r, body)
		return
	}

	// Inspect JSON-RPC request via shared Firewall engine (supports cross-transport session taint!)
	fwd, blocked := s.Firewall.InspectClientRequest(trimmed)
	if blocked != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-AgentWAF-Decision", "BLOCKED")
		// Return HTTP 200 with JSON-RPC error object per MCP Streamable HTTP spec
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blocked)
		_, _ = w.Write([]byte("\n"))
		return
	}

	s.forwardRaw(w, r, fwd)
}

func (s *Server) forwardRaw(w http.ResponseWriter, r *http.Request, body []byte) {
	target := s.resolveTargetURL(r.URL)

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadGateway)
		return
	}

	// Copy safe headers (preserve Authorization, Accept, Content-Type, Mcp-Session-Id)
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}

	upResp, err := s.HTTPClient.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream MCP unreachable: %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	ct := strings.ToLower(upResp.Header.Get("Content-Type"))

	// Handle Server-Sent Events (text/event-stream) line-by-line, inspecting each `data:` JSON-RPC payload
	if strings.Contains(ct, "text/event-stream") {
		copyResponseHeaders(w, upResp.Header)
		w.Header().Set("X-AgentWAF-Mode", "sse-inline")
		w.WriteHeader(upResp.StatusCode)
		flusher, _ := w.(http.Flusher)

		sc := bufio.NewScanner(upResp.Body)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data:") {
				payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if strings.HasPrefix(payload, "{") {
					inspected := s.Firewall.InspectServerResponse([]byte(payload))
					_, _ = fmt.Fprintf(w, "data: %s\n", string(inspected))
					if flusher != nil {
						flusher.Flush()
					}
					continue
				}
			}
			_, _ = fmt.Fprintf(w, "%s\n", line)
			if flusher != nil {
				flusher.Flush()
			}
		}
		return
	}

	// Standard application/json response
	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "failed reading upstream response", http.StatusBadGateway)
		return
	}

	if strings.Contains(ct, "application/json") && len(bytes.TrimSpace(respBytes)) > 0 {
		respBytes = s.Firewall.InspectServerResponse(bytes.TrimSpace(respBytes))
	}

	copyResponseHeaders(w, upResp.Header)
	w.Header().Del("Content-Length")
	w.Header().Set("X-AgentWAF-Mode", "http-inline")
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBytes)
}

func (s *Server) resolveTargetURL(reqURL *url.URL) string {
	u := *s.UpstreamURL
	// If upstream has an explicit path (e.g. /mcp) and client hit "/", keep upstream path.
	if reqURL.Path != "" && reqURL.Path != "/" {
		u.Path = reqURL.Path
	}
	if reqURL.RawQuery != "" {
		u.RawQuery = reqURL.RawQuery
	}
	return u.String()
}

func copyResponseHeaders(w http.ResponseWriter, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
}
