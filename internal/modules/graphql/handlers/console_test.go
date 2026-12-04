package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testSettings() ConsoleSettings {
	return ConsoleSettings{
		Endpoint: "/auth/graphql", AssetBase: "/auth/graphql/console/assets/",
		CDN: DefaultConsoleCDN, CDNOrigin: "https://cdn.jsdelivr.net",
		CSRFURL: "/auth/csrf-token", CSRFHeader: "X-CSRF-Token",
	}
}

func TestConsolePage(t *testing.T) {
	console, err := NewConsole(testSettings())
	require.NoError(t, err)
	w := httptest.NewRecorder()
	console.Page(w, httptest.NewRequest(http.MethodGet, "/auth/graphql/console", nil))
	// Attribute values are HTML-escaped ("+" is "&#43;"); a browser reads
	// them decoded.
	body := html.UnescapeString(w.Body.String())

	csp := w.Header().Get("Content-Security-Policy")
	require.Contains(t, csp, "script-src 'self' https://cdn.jsdelivr.net;")
	require.Contains(t, csp, "connect-src 'self';")
	require.Contains(t, csp, "frame-ancestors 'none'")
	require.NotContains(t, csp, "unsafe-eval")
	require.NotContains(t, regexp.MustCompile(`script-src[^;]*`).FindString(csp), "unsafe-inline", "no inline script")
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))

	// Every file from the CDN carries its integrity hash; nothing else is
	// loaded from another origin.
	remote := regexp.MustCompile(`(?:src|href)="(https://[^"]+)"([^>]*)>`).FindAllStringSubmatch(body, -1)
	require.Len(t, remote, len(cdnStyles)+len(cdnScripts))
	for _, match := range remote {
		require.True(t, strings.HasPrefix(match[1], DefaultConsoleCDN+"/"), match[1])
		require.Regexp(t, `integrity="sha384-[A-Za-z0-9+/=]{64}" crossorigin="anonymous"`, match[2], match[1])
	}
	require.NotRegexp(t, `<script>`, body, "no inline script")
	require.Contains(t, body, `data-csrf-header="X-CSRF-Token"`)
	require.Contains(t, body, `src="/auth/graphql/console/assets/console.js?v=`)
}

func TestConsoleEscapesSettings(t *testing.T) {
	settings := testSettings()
	settings.Endpoint = `/g"><script>alert(1)</script>`
	console, err := NewConsole(settings)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	console.Page(w, httptest.NewRequest(http.MethodGet, "/", nil))
	require.NotContains(t, w.Body.String(), "<script>alert")
}

func TestConsoleAssets(t *testing.T) {
	console, err := NewConsole(testSettings())
	require.NoError(t, err)
	get := func(name, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/auth/graphql/console/assets/"+name+query, nil)
		r.SetPathValue("file", name)
		w := httptest.NewRecorder()
		console.Asset(w, r)
		return w
	}
	w := get("console.js", "?v="+console.version)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "text/javascript; charset=utf-8", w.Header().Get("Content-Type"))
	require.Contains(t, w.Header().Get("Cache-Control"), "immutable")
	require.Equal(t, "no-cache", get("console.css", "").Header().Get("Cache-Control"))
	for _, name := range []string{"../console.go", "console.html", "templates/console.html", ""} {
		require.Equal(t, http.StatusNotFound, get(name, "").Code, name)
	}
}
