// Package main generates Markdown API reference documentation from the Babbel OpenAPI specification.
package main

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"
)

// OpenAPISpec models the subset of the OpenAPI specification used for Markdown generation.
type OpenAPISpec struct {
	OpenAPI string `yaml:"openapi"`
	Info    struct {
		Title       string `yaml:"title"`
		Description string `yaml:"description"`
		Version     string `yaml:"version"`
	} `yaml:"info"`
	Servers []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths      map[string]map[string]Operation `yaml:"paths"`
	Components struct {
		Schemas         map[string]any       `yaml:"schemas"`
		SecuritySchemes map[string]any       `yaml:"securitySchemes"`
		Parameters      map[string]Parameter `yaml:"parameters"`
	} `yaml:"components"`
	Tags []struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	} `yaml:"tags"`
}

// Operation describes one OpenAPI operation with the fields used in the generated reference.
type Operation struct {
	Summary     string                `yaml:"summary"`
	Description string                `yaml:"description"`
	Tags        []string              `yaml:"tags"`
	Parameters  []Parameter           `yaml:"parameters"`
	RequestBody map[string]any        `yaml:"requestBody"`
	Responses   map[string]any        `yaml:"responses"`
	Security    []map[string][]string `yaml:"security"`
	OperationID string                `yaml:"operationId"`
}

// Parameter describes an OpenAPI parameter definition with its validation schema.
type Parameter struct {
	Name        string         `yaml:"name"`
	In          string         `yaml:"in"`
	Required    bool           `yaml:"required"`
	Description string         `yaml:"description"`
	Schema      map[string]any `yaml:"schema"`
	Ref         string         `yaml:"$ref"`
	Example     any            `yaml:"example"`
}

// EndpointInfo holds the endpoint metadata used for grouping and sorting.
type EndpointInfo struct {
	Method    string
	Path      string
	Operation Operation
	SortKey   string
}

const markdownTemplate = `# {{.Info.Title}} API Reference

{{.Info.Description}}

**Version:** {{.Info.Version}}  
**Base URL:** {{(index .Servers 0).URL}}

## Table of Contents

1. [Authentication](#authentication)
2. [Authorization](#authorization)
3. [Common Parameters](#common-parameters)
4. [Response Formats](#response-formats)
5. [Error Handling](#error-handling)
6. [API Endpoints](#api-endpoints)
{{range .Tags}}   - [{{.Name}}](#{{kebab .Name}})
{{end}}

---

## Authentication

The Babbel API uses session-based authentication with a signed session cookie. All endpoints require authentication except:
- ` + "`GET /health`" + ` - Health check endpoint
- ` + "`POST /sessions`" + ` - Login endpoint
- ` + "`GET /auth/config`" + ` - Authentication configuration

### Authentication Methods

1. **Local Authentication**
   - Username/password authentication
   - Login: ` + "`POST /sessions`" + ` with ` + "`{\"username\": \"string\", \"password\": \"string\"}`" + `
   - Returns session cookie valid for 24 hours

2. **OAuth/OIDC Authentication**
   - Supports Microsoft Entra ID, Google, Okta
   - Start flow: ` + "`POST /auth/oauth?frontend_url=<redirect_url>`" + `
   - Auto-provisioning for new users (default role: viewer)

3. **Session Management**
   - Check session: ` + "`GET /sessions/current`" + `
   - Logout: ` + "`DELETE /sessions/current`" + `

## Authorization

Role-based access control (RBAC) with three roles:

| Role | Permissions |
|------|------------|
| **admin** | Full system access including user management |
| **editor** | Create, read, update, delete content (stations, voices, stories, bulletins) |
| **viewer** | Read-only access to all resources |

## Common Parameters

### Pagination
Paginated list endpoints return metadata at the response root:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| ` + "`limit`" + ` | integer | 20 | Maximum items per page (1-100) |
| ` + "`offset`" + ` | integer | 0 | Number of items to skip |

### Modern Query Parameters
Most resource list endpoints support advanced querying:

| Parameter | Type | Example | Description |
|-----------|------|---------|-------------|
| ` + "`search`" + ` | string | ` + "`search=news`" + ` | Substring search on endpoints that declare it |
| ` + "`filter[field]`" + ` | string | ` + "`filter[station_id]=5`" + ` | Filter by field value |
| ` + "`filter[field][op]`" + ` | string | ` + "`filter[created_at][gte]=2024-01-01`" + ` | Advanced filtering with operators |
| ` + "`sort`" + ` | string | ` + "`sort=-created_at`" + ` | Sort results (- for DESC, field:asc/desc) |
| ` + "`fields`" + ` | string | ` + "`fields=id,name,created_at`" + ` | Select specific fields to return |

#### Filter Operators
- ` + "`gte`" + `: Greater than or equal
- ` + "`lte`" + `: Less than or equal
- ` + "`gt`" + `: Greater than
- ` + "`lt`" + `: Less than
- ` + "`ne`" + `: Not equal
- ` + "`in`" + `: In list (comma-separated)
- ` + "`between`" + `: Between two values (comma-separated)
- ` + "`like`" + `: Literal substring matching; case sensitivity follows the column collation (case-insensitive by default)

### Special Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| ` + "`trashed`" + ` | string | Soft-delete filter on stories and users only: ` + "`only`" + ` (deleted only), ` + "`with`" + ` (include deleted) |
| ` + "`include_suspended`" + ` | boolean | Include suspended users |
| ` + "`download`" + ` | boolean | Force file download with appropriate headers |
| ` + "`force`" + ` | boolean | Force regeneration of cached resources |
| ` + "`max_age`" + ` | integer | Maximum age in seconds for cached resources |

## Response Formats

### Success Response - Single Resource
` + "```json" + `
{
  "id": 1,
  "name": "Example",
  "created_at": "2024-01-15T10:30:00Z",
  "updated_at": "2024-01-15T10:30:00Z"
}
` + "```" + `

### Success Response - List with Pagination
` + "```json" + `
{
  "data": [
    {
      "id": 1,
      "name": "Example 1"
    },
    {
      "id": 2,
      "name": "Example 2"
    }
  ],
  "total": 150,
  "limit": 20,
  "offset": 0
}
` + "```" + `

### Created Response
` + "```json" + `
{
  "id": 123,
  "message": "Resource created successfully"
}
` + "```" + `

## Error Handling

The API uses RFC 9457 Problem Details for error responses:

` + "```json" + `
{
  "type": "https://babbel.api/problems/validation-error",
  "title": "Validation Error",
  "status": 422,
  "detail": "The request contains invalid fields",
  "errors": [
    {
      "field": "name",
      "message": "Name is required"
    }
  ]
}
` + "```" + `

### Common Error Types

| Status | Type | Description |
|--------|------|-------------|
| 400 | ` + "`bad-request`" + ` | Malformed request or domain validation error |
| 401 | ` + "`unauthorized`" + ` | Missing or invalid authentication |
| 403 | ` + "`forbidden`" + ` | Insufficient permissions |
| 404 | ` + "`not-found`" + ` | Resource not found |
| 409 | ` + "`conflict`" + ` | Resource conflict (duplicate, dependency) |
| 422 | ` + "`validation-error`" + ` | Request body validation errors |
| 500 | ` + "`internal-server-error`" + ` | Server error |

---

## API Endpoints

{{range $tag := .Tags}}
### {{$tag.Name}}

{{if $tag.Description}}{{$tag.Description}}{{end}}

{{range $endpoint := index $.EndpointsByTag $tag.Name}}
#### {{$endpoint.Operation.Summary}}

` + "`{{$endpoint.Method}} {{$endpoint.Path}}`" + `

{{if $endpoint.Operation.Description}}{{$endpoint.Operation.Description}}{{end}}

{{if $endpoint.Operation.Parameters}}
**Parameters:**

| Name | In | Type | Required | Description |
|------|-----|------|----------|-------------|
{{range $param := $endpoint.Operation.Parameters}}| ` + "`{{$param.Name}}`" + ` | {{$param.In}} | {{getParamType $param}} | {{if $param.Required}}Yes{{else}}No{{end}} | {{$param.Description}} |
{{end}}{{end}}

{{if $endpoint.Operation.RequestBody}}
**Request Body:** {{getRequestBodyInfo $endpoint.Operation.RequestBody}}
{{end}}

{{if hasSuccessResponse $endpoint.Operation.Responses}}
**Response:** {{getSuccessResponse $endpoint.Operation.Responses}}
{{end}}

{{if hasErrorResponses $endpoint.Operation.Responses}}
**Error Responses:**
{{range $code, $response := $endpoint.Operation.Responses}}{{if isErrorCode $code}}
- ` + "`{{$code}}`" + `: {{getResponseDescription $response}}{{end}}{{end}}
{{end}}

---
{{end}}
{{end}}

## Additional Resources

- [OpenAPI Specification](../openapi.yaml) - Full API specification
- [Authentication Guide](AUTHENTICATION.md) - Detailed authentication setup
- [Docker Setup](DOCKER.md) - Container deployment guide
- [Development Guide](DEVELOPMENT.md) - Local development setup
`

func main() {
	var (
		input  = flag.String("input", "openapi.yaml", "Input OpenAPI specification file")
		output = flag.String("output", "docs/API_REFERENCE.md", "Output markdown file")
	)
	flag.Parse()

	data, err := os.ReadFile(*input)
	if err != nil {
		slog.Error("Failed to read OpenAPI spec", "error", err)
		os.Exit(1)
	}

	var spec OpenAPISpec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		slog.Error("Failed to parse OpenAPI spec", "error", err)
		os.Exit(1)
	}

	outputDir := filepath.Dir(*output)
	if err := os.MkdirAll(outputDir, 0750); err != nil {
		slog.Error("Failed to create output directory", "error", err)
		os.Exit(1)
	}

	markdown, err := generateMarkdown(spec)
	if err != nil {
		slog.Error("Failed to generate markdown", "error", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*output, []byte(markdown), 0600); err != nil {
		slog.Error("Failed to write output", "error", err)
		os.Exit(1)
	}

	fmt.Printf("✓ Documentation generated at %s\n", *output)
}

// resolveParameters resolves $ref parameters against the components/parameters map.
func resolveParameters(params []Parameter, componentParams map[string]Parameter) []Parameter {
	resolvedParams := make([]Parameter, 0, len(params))
	for _, param := range params {
		if param.Ref != "" {
			parts := strings.Split(param.Ref, "/")
			if len(parts) == 4 && parts[0] == "#" && parts[1] == "components" && parts[2] == "parameters" {
				paramName := parts[3]
				if resolvedParam, ok := componentParams[paramName]; ok {
					resolvedParams = append(resolvedParams, resolvedParam)
				}
			}
		} else {
			resolvedParams = append(resolvedParams, param)
		}
	}
	return resolvedParams
}

func collectEndpointsByTag(spec OpenAPISpec) map[string][]EndpointInfo {
	endpointsByTag := make(map[string][]EndpointInfo)

	for path, methods := range spec.Paths {
		for method, op := range methods {
			op.Parameters = resolveParameters(op.Parameters, spec.Components.Parameters)

			endpoint := EndpointInfo{
				Method:    strings.ToUpper(method),
				Path:      path,
				Operation: op,
				SortKey:   path + method,
			}

			if len(op.Tags) == 0 {
				op.Tags = []string{"Other"}
			}
			for _, tag := range op.Tags {
				endpointsByTag[tag] = append(endpointsByTag[tag], endpoint)
			}
		}
	}

	for tag := range endpointsByTag {
		slices.SortFunc(endpointsByTag[tag], func(a, b EndpointInfo) int {
			return cmp.Compare(a.SortKey, b.SortKey)
		})
	}

	return endpointsByTag
}

func toKebabCase(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), " ", "-")
}

func getParameterType(param Parameter) string {
	if param.Schema != nil {
		if t, ok := param.Schema["type"].(string); ok {
			return t
		}
	}
	return "string"
}

func formatRequestBodyInfo(rb map[string]any) string {
	if content, ok := rb["content"].(map[string]any); ok {
		contentTypes := slices.Collect(maps.Keys(content))

		desc := ""
		if d, ok := rb["description"].(string); ok {
			desc = " - " + d
		}

		if len(contentTypes) > 0 {
			return fmt.Sprintf("`%s`%s", contentTypes[0], desc)
		}
	}
	return "Required"
}

func isSuccessCode(code string) bool {
	status, err := strconv.Atoi(code)
	return code == "2XX" || (err == nil && status >= 200 && status < 300)
}

func checkHasSuccessResponse(responses map[string]any) bool {
	for code := range responses {
		if isSuccessCode(code) {
			return true
		}
	}
	return false
}

func extractSuccessResponse(responses map[string]any) string {
	for _, code := range slices.Sorted(maps.Keys(responses)) {
		if isSuccessCode(code) {
			resp := responses[code]
			if respMap, ok := resp.(map[string]any); ok {
				if desc, ok := respMap["description"].(string); ok {
					return fmt.Sprintf("`%s` - %s", code, desc)
				}
			}
			return fmt.Sprintf("`%s`", code)
		}
	}
	return ""
}

func checkHasErrorResponses(responses map[string]any) bool {
	for code := range responses {
		if isHTTPErrorCode(code) {
			return true
		}
	}
	return false
}

func isHTTPErrorCode(code string) bool {
	return !isSuccessCode(code)
}

func extractResponseDescription(response any) string {
	if respMap, ok := response.(map[string]any); ok {
		if desc, ok := respMap["description"].(string); ok {
			return desc
		}
	}
	return "Error"
}

func createTemplateFuncMap() template.FuncMap {
	return template.FuncMap{
		"upper":                  strings.ToUpper,
		"lower":                  strings.ToLower,
		"replace":                strings.ReplaceAll,
		"kebab":                  toKebabCase,
		"getParamType":           getParameterType,
		"getRequestBodyInfo":     formatRequestBodyInfo,
		"hasSuccessResponse":     checkHasSuccessResponse,
		"getSuccessResponse":     extractSuccessResponse,
		"hasErrorResponses":      checkHasErrorResponses,
		"isErrorCode":            isHTTPErrorCode,
		"getResponseDescription": extractResponseDescription,
	}
}

func generateMarkdown(spec OpenAPISpec) (string, error) {
	endpointsByTag := collectEndpointsByTag(spec)

	if len(spec.Tags) == 0 {
		for tag := range endpointsByTag {
			spec.Tags = append(spec.Tags, struct {
				Name        string `yaml:"name"`
				Description string `yaml:"description"`
			}{Name: tag})
		}
		slices.SortFunc(spec.Tags, func(a, b struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
		}) int {
			return cmp.Compare(a.Name, b.Name)
		})
	}

	templateData := struct {
		OpenAPISpec
		EndpointsByTag map[string][]EndpointInfo
	}{
		OpenAPISpec:    spec,
		EndpointsByTag: endpointsByTag,
	}

	funcMap := createTemplateFuncMap()
	tmpl, err := template.New("markdown").Funcs(funcMap).Parse(markdownTemplate)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, templateData); err != nil {
		return "", err
	}

	return buf.String(), nil
}
