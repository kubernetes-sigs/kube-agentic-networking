/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"os"
	"strings"
)

// omitMCPHeaders makes the e2e helpers send body-only MCP requests, like clients
// that predate SEP-2243. With the gateway's header sync filter, policies that match
// on Mcp-Method/Mcp-Name must still work. Enable with E2E_OMIT_MCP_HEADERS=1.
var omitMCPHeaders = os.Getenv("E2E_OMIT_MCP_HEADERS") == "1"

// initializeMethodHeader returns the Mcp-Method header for the initialize request.
// When headers are omitted it returns a harmless dummy so the curl arguments stay paired.
func initializeMethodHeader() string {
	if omitMCPHeaders {
		return "X-Omitted-Mcp-Method: initialize"
	}
	return "Mcp-Method: initialize"
}

// adjustMCPHeaderArgs applies omitMCPHeaders and the per-session spoof overrides to curl "-H" arguments.
// spoof, when non-nil, replaces the Mcp-* headers derived from the request body, so a test can send
// headers that disagree with the body. It lives on the session so parallel tests never share it.
func adjustMCPHeaderArgs(args []string, spoof map[string]string) []string {
	if !omitMCPHeaders && spoof == nil {
		return args
	}
	out := make([]string, 0, len(args)+4)
	for i := 0; i < len(args); i++ {
		if args[i] == "-H" && i+1 < len(args) {
			h := strings.ToLower(args[i+1])
			if strings.HasPrefix(h, "mcp-method:") || strings.HasPrefix(h, "mcp-name:") {
				i++
				continue
			}
		}
		out = append(out, args[i])
	}
	for k, v := range spoof {
		out = append(out, "-H", k+": "+v)
	}
	return out
}
