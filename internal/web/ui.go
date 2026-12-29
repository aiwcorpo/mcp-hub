package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// dist holds the build of the portal (web/, `npm run build`). Without a build
// only the .gitkeep placeholder is present and the root answers with a hint.
//
//go:embed all:dist
var dist embed.FS

const uiCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

// apiPrefixes belong to the hub itself. A path below them that no route
// handles is an error, not a screen of the portal.
var apiPrefixes = []string{"/api/", "/mcp", "/auth/", "/oauth/", "/.well-known/"}

func embeddedPortal() fs.FS {
	sub, err := fs.Sub(dist, "dist/app")
	if err != nil {
		return nil
	}
	return sub
}

// portalHandler serves the single page application from fsys: files by name,
// and index.html for any other path without an extension so that the router of
// the portal can handle deep links. A nil or empty fsys serves a plain hint.
func portalHandler(fsys fs.FS) http.Handler {
	var index []byte
	if fsys != nil {
		index, _ = fs.ReadFile(fsys, "index.html")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasAPIPrefix(r.URL.Path) {
			notFound(w)
			return
		}
		if index == nil {
			if r.URL.Path != "/" {
				notFound(w)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("mcp-hub\n\nThe portal is not part of this build (run npm run build in web/). API: /api/v1/openapi.yaml. Sign in: /auth/login.\n"))
			return
		}

		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if info, err := fs.Stat(fsys, name); err == nil && !info.IsDir() {
				serveAsset(w, r, fsys, name)
				return
			}
			if path.Ext(name) != "" {
				notFound(w)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy", uiCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index))
	})
}

func hasAPIPrefix(p string) bool {
	for _, prefix := range apiPrefixes {
		if p == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// serveAsset sends a built file. The build puts a content hash in the name of
// every script and stylesheet, so those can be cached for good.
func serveAsset(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		notFound(w)
		return
	}
	setAssetHeaders(w, name)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("{\"error\":\"not found\"}\n"))
}

func setAssetHeaders(w http.ResponseWriter, name string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ext := path.Ext(name); ext == ".js" || ext == ".css" {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
}
