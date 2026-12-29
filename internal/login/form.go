package login

import (
	"html/template"
	"net/http"
)

var localForm = template.Must(template.New("form").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Sign-in of the bootstrap administrator of mcp-hub.">
<title>mcp-hub sign-in</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 22rem; margin: 4rem auto; padding: 0 1rem; color: #1b1b1b; background: #fafafa; }
label { display: block; margin-top: 1rem; }
input { width: 100%; padding: .5rem; box-sizing: border-box; font: inherit; }
button { margin-top: 1.5rem; padding: .5rem 1.25rem; font: inherit; }
.error { color: #a40000; }
.note { color: #555; font-size: .9rem; }
</style>
</head>
<body>
<h1>mcp-hub</h1>
<p class="note">No identity provider is configured, so only the bootstrap administrator can sign in. The password is in the log of the init container.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/auth/local">
<input type="hidden" name="next" value="{{.Next}}">
<label for="username">User name</label>
<input id="username" name="username" autocomplete="username" value="admin" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
</body>
</html>
`))

func (m *Manager) renderLocalForm(w http.ResponseWriter, status int, next, errText string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = localForm.Execute(w, map[string]string{"Next": next, "Error": errText})
}
