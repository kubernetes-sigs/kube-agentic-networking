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

package constants

const (
	// Envoy proxy name format
	ProxyNameFormat = "envoy-proxy-%s"
	// EnvoyBootstrapCfgFileName is the name of the Envoy bootstrap configuration file.
	EnvoyBootstrapCfgFileName = "envoy.yaml"

	// ListenerNameFormat is the format string for Envoy listener names, becoming `listener-<port>`.
	ListenerNameFormat = "listener-%d"
	// RouteNameFormat is the format string for Envoy route configuration names, becoming `route-<port>`.
	RouteNameFormat = "route-%d"
	// EnvoyRouteNameFormat is the format string for individual Envoy route names within a RouteConfiguration,
	// becoming `<namespace>-<httproute-name>-rule<rule-index>-match<match-index>`.
	EnvoyRouteNameFormat = "%s-%s-rule%d-match%d"
	// VHostNameFormat is the format string for Envoy virtual host names, becoming `<gateway-name>-vh-<port>-<domain>`.
	VHostNameFormat = "%s-vh-%d-%s"
	// ClusterNameFormat is the format string for Envoy cluster names, becoming `<namespace>-<backend-name>`.
	ClusterNameFormat = "%s-%s"

	// EnvoyBootstrapMountPath is the path where the Envoy bootstrap configuration is mounted.
	EnvoyBootstrapMountPath = "/etc/envoy/bootstrap"

	// GatewayNameLabel is the label key used to identify resources associated with a specific Gateway.
	// This label was formally introduced in https://gateway-api.sigs.k8s.io/geps/gep-1762/#automated-deployments.
	GatewayNameLabel = "gateway.networking.k8s.io/gateway-name"

	// EnvoyInfraConfigChecksumAnnotation is applied to the Envoy Deployment pod template so updates to
	// rendered bootstrap/SDS ConfigMap data roll pods (ConfigMap volume updates alone do not restart containers).
	EnvoyInfraConfigChecksumAnnotation = ProjectName + "/envoy-infra-config-checksum"

	// GatewayExtAuthRBACFilterName is the name for Envoy RBAC filter for Gateway ExternalAuth shadowRules.
	GatewayExtAuthRBACFilterName = "envoy.filters.http.rbac.gateway_extauth"
	// BackendExtAuthRBACFilterName is the name for Envoy RBAC filter for Backend ExternalAuth shadowRules.
	BackendExtAuthRBACFilterName = "envoy.filters.http.rbac.backend_extauth"
	// GatewayAllowRBACFilterName is the name for Envoy RBAC filter for Gateway Allow policies.
	GatewayAllowRBACFilterName = "envoy.filters.http.rbac.gateway_allow"
	// BackendAllowRBACFilterName is the name for Envoy RBAC filter for Backend Allow policies.
	BackendAllowRBACFilterName = "envoy.filters.http.rbac.backend_allow"

	// ObservabilityLuaFilterName is the Lua filter that derives security event attributes from RBAC/MCP metadata.
	ObservabilityLuaFilterName = "envoy.filters.http.lua.observability"

	// MCPHeaderSyncLuaFilterName is the Lua filter that overwrites the Mcp-Method and
	// Mcp-Name request headers with values derived from the parsed MCP request body.
	MCPHeaderSyncLuaFilterName = "envoy.filters.http.lua.mcp_header_sync"

	// ObservabilityMetadataNamespace is the dynamic metadata namespace written by the observability Lua filter.
	ObservabilityMetadataNamespace = "agentic_obs"
)
