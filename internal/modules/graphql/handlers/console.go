package handlers

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

//go:embed templates/console.html assets/console.js assets/console.css
var consoleFS embed.FS

var consoleTemplate = template.Must(template.ParseFS(consoleFS, "templates/console.html"))

// consoleAssets are the module's own files the console page loads, by the
// name in their URL. Nothing else is served.
var consoleAssets = map[string]string{
	"console.js":  "text/javascript; charset=utf-8",
	"console.css": "text/css; charset=utf-8",
}

// DefaultConsoleCDN is where the console loads GraphiQL and React from.
const DefaultConsoleCDN = "https://cdn.jsdelivr.net/npm"

// cdnFile is a file the console loads from the CDN, pinned by version and
// by its Subresource Integrity hash: the browser refuses a file whose bytes
// differ, whoever serves it. To upgrade, change the path and recompute the
// hash: openssl dgst -sha384 -binary FILE | openssl base64 -A.
type cdnFile struct {
	path, integrity string
}

// GraphiQL 4 is the last version with a single browser bundle; it needs
// React 18, the last React with one. The Explorer plugin (4.0.x pairs with
// GraphiQL 4.1) builds operations by clicking fields and filling in their
// arguments.
var (
	cdnStyles = []cdnFile{
		{"/graphiql@4.1.2/graphiql.min.css", "sha384-1el1QShFBnnXTx9x/Cprg82hZWKt0ry29OAYIXt05swbi0KcZDFoj0CWguMpopJr"},
		{"/@graphiql/plugin-explorer@4.0.6/dist/style.css", "sha384-XffIsImDMwexX8UM/Bg3tss0MZOeQmZcnHzk0avUrw9ff0IQ2g9j7QLA6m2lz5D0"},
	}
	cdnScripts = []cdnFile{
		{"/react@18.3.1/umd/react.production.min.js", "sha384-DGyLxAyjq0f9SPpVevD6IgztCFlnMF6oW/XQGmfe+IsZ8TqEiDrcHkMLKI6fiB/Z"},
		{"/react-dom@18.3.1/umd/react-dom.production.min.js", "sha384-gTGxhz21lVGYNMcdJOyq01Edg0jhn/c22nsx0kyqP0TxaV5WVdsSH1fSDUf5YJj1"},
		{"/graphiql@4.1.2/graphiql.min.js", "sha384-9XdHu7ajgGJziD4J1zNBKQ842Q/+zZfDv+ib1eMhZWBH6hPAs806x+Jbcf0yNO6B"},
		{"/@graphiql/plugin-explorer@4.0.6/dist/index.umd.js", "sha384-gXYG2RCFRuAiKUaKTbKxOVlvr0U9z0D/V/l5jdvRSH46vQ+9cpkG2d3ByiggUYvD"},
	}
)

// ConsoleSettings are what the page needs.
type ConsoleSettings struct {
	// Endpoint is the GraphQL endpoint's path, as the browser requests it.
	Endpoint string
	// AssetBase is the path the module's own console files are served
	// under, ending in "/".
	AssetBase string
	// CDN is the base URL GraphiQL and React are loaded from, without a
	// trailing slash, and CDNOrigin its scheme and host, for the
	// Content-Security-Policy.
	CDN, CDNOrigin string
	// CSRFURL and CSRFHeader are the csrf module's token route and header,
	// empty when the module is not registered.
	CSRFURL, CSRFHeader string
}

// Console is the rendered console page.
type Console struct {
	page    []byte
	csp     string
	version string
}

type consoleScript struct {
	URL, Integrity string
}

type consoleView struct {
	ConsoleSettings
	Styles  []consoleScript
	Scripts []consoleScript
	Version string
}

// NewConsole renders the page once: nothing on it changes after Initialize.
func NewConsole(settings ConsoleSettings) (*Console, error) {
	sum := sha256.New()
	for _, name := range []string{"console.js", "console.css"} {
		body, err := consoleFS.ReadFile("assets/" + name)
		if err != nil {
			return nil, err
		}
		sum.Write(body)
	}
	view := consoleView{
		ConsoleSettings: settings,
		Version:         hex.EncodeToString(sum.Sum(nil))[:12],
	}
	for _, file := range cdnStyles {
		view.Styles = append(view.Styles, consoleScript{settings.CDN + file.path, file.integrity})
	}
	for _, file := range cdnScripts {
		view.Scripts = append(view.Scripts, consoleScript{settings.CDN + file.path, file.integrity})
	}
	var page bytes.Buffer
	if err := consoleTemplate.Execute(&page, view); err != nil {
		return nil, fmt.Errorf("graphql: console page: %w", err)
	}
	return &Console{page: page.Bytes(), csp: consoleCSP(settings.CDNOrigin), version: view.Version}, nil
}

// consoleCSP lets the page run its own script and the pinned CDN files, and
// send requests only to its own origin. GraphiQL sets styles from script,
// so style-src allows inline styles; nothing on the page is markup a
// client supplied. Fonts and images are data: URIs in GraphiQL's
// stylesheet. The page cannot be framed, submit forms or change its base.
func consoleCSP(cdnOrigin string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'self' " + cdnOrigin,
		"style-src 'self' 'unsafe-inline' " + cdnOrigin,
		"connect-src 'self'",
		"font-src data:",
		"img-src 'self' data:",
		"form-action 'none'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
	}, "; ")
}

func pageHeaders(header http.Header, contentType string) {
	header.Set("Content-Type", contentType)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// Page serves the console.
func (c *Console) Page(w http.ResponseWriter, _ *http.Request) {
	header := w.Header()
	pageHeaders(header, "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", c.csp)
	header.Set("Cache-Control", "no-store")
	_, _ = w.Write(c.page)
}

// Asset serves one of the console's own files.
func (c *Console) Asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	contentType, ok := consoleAssets[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, err := consoleFS.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	header := w.Header()
	pageHeaders(header, contentType)
	if r.URL.Query().Get("v") == c.version {
		header.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		header.Set("Cache-Control", "no-cache")
	}
	_, _ = w.Write(body)
}
