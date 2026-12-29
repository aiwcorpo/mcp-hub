// Package spec embeds the OpenAPI document, the only contract of the REST API.
package spec

import _ "embed"

// OpenAPI is the content of openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
