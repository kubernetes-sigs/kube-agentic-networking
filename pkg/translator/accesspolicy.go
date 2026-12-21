/*
Copyright 2025 The Kubernetes Authors.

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

package translator

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	rbacconfigv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	rbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/klog/v2"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	agenticv0alpha0 "sigs.k8s.io/kube-agentic-networking/api/v0alpha0"
	agenticv1alpha2 "sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
	"sigs.k8s.io/kube-agentic-networking/pkg/constants"
	helpersv1alpha2 "sigs.k8s.io/kube-agentic-networking/pkg/helpers"
)

// buildGatewayLevelRBACFilters finds all AccessPolicies targeting the Gateway and translates them into HTTP filters.
func (t *Translator) buildGatewayLevelRBACFilters(gateway *gatewayv1.Gateway) ([]*hcm.HttpFilter, error) {
	gwPolicies, err := t.findAccessPoliciesForTarget(gatewayv1.GroupName, "Gateway", gateway.Namespace, gateway.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to find Gateway access policies: %w", err)
	}

	var filters []*hcm.HttpFilter
	var extAuthPolicy *agenticv1alpha2.XAccessPolicy
	var allowPolicies []*agenticv1alpha2.XAccessPolicy

	for _, policy := range gwPolicies {
		if policy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth {
			if extAuthPolicy == nil {
				extAuthPolicy = policy
			}
		} else if policy.Spec.Action == agenticv1alpha2.ActionTypeAllow {
			allowPolicies = append(allowPolicies, policy)
		}
	}

	// 1. Handle ExternalAuth policy (at most one)
	if extAuthPolicy != nil {
		rbacProto := t.buildRBACConfigWithCommonPolicies(extAuthPolicy)
		rbacTypedConfig, err := anypb.New(rbacProto)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &hcm.HttpFilter{
			Name: constants.GatewayExtAuthRBACFilterName,
			ConfigType: &hcm.HttpFilter_TypedConfig{
				TypedConfig: rbacTypedConfig,
			},
		})
	}

	// 2. Handle all Allow policies (merged into one filter)
	if len(allowPolicies) > 0 {
		rbacProto := t.mergeAllowPoliciesToRBAC(allowPolicies)
		rbacTypedConfig, err := anypb.New(rbacProto)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &hcm.HttpFilter{
			Name: constants.GatewayAllowRBACFilterName,
			ConfigType: &hcm.HttpFilter_TypedConfig{
				TypedConfig: rbacTypedConfig,
			},
		})
	}

	return filters, nil
}

// buildBackendLevelRBACFilters creates placeholder RBAC filters for backends.
// These will be overridden at the cluster level by actual policies.
func (t *Translator) buildBackendLevelRBACFilters() ([]*hcm.HttpFilter, error) {
	var filters []*hcm.HttpFilter
	rbacProto := &rbacv3.RBAC{}
	rbacTypedConfig, err := anypb.New(rbacProto)
	if err != nil {
		return nil, err
	}

	filters = append(filters, &hcm.HttpFilter{
		Name: constants.BackendExtAuthRBACFilterName,
		ConfigType: &hcm.HttpFilter_TypedConfig{
			TypedConfig: rbacTypedConfig,
		},
	})

	filters = append(filters, &hcm.HttpFilter{
		Name: constants.BackendAllowRBACFilterName,
		ConfigType: &hcm.HttpFilter_TypedConfig{
			TypedConfig: rbacTypedConfig,
		},
	})

	return filters, nil
}

// buildBackendLevelRBACOverrides creates the TypedPerFilterConfig for a cluster, specifically for the RBAC filter overrides.
func (t *Translator) buildBackendLevelRBACOverrides(backend *agenticv0alpha0.XBackend) (map[string]*anypb.Any, error) {
	perFilterConfig := make(map[string]*anypb.Any)

	// 1. Find and sort AccessPolicies targeting the Backend.
	backendPolicies, err := t.findAccessPoliciesForTarget(agenticv0alpha0.GroupName, "XBackend", backend.Namespace, backend.Name)
	if err != nil {
		return nil, err
	}

	var extAuthPolicy *agenticv1alpha2.XAccessPolicy
	var allowPolicies []*agenticv1alpha2.XAccessPolicy

	for _, policy := range backendPolicies {
		if policy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth {
			if extAuthPolicy == nil {
				extAuthPolicy = policy
			}
		} else if policy.Spec.Action == agenticv1alpha2.ActionTypeAllow {
			allowPolicies = append(allowPolicies, policy)
		}
	}

	// 1. Handle ExternalAuth policy (at most one)
	if extAuthPolicy != nil {
		rbacProto := t.buildRBACConfigWithCommonPolicies(extAuthPolicy)
		rbacPerRouteProto := &rbacv3.RBACPerRoute{
			Rbac: rbacProto,
		}
		rbacTypedConfig, err := anypb.New(rbacPerRouteProto)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal RBACPerRoute proto: %w", err)
		}
		perFilterConfig[constants.BackendExtAuthRBACFilterName] = rbacTypedConfig
	}

	// 2. Handle all Allow policies (merged into one filter)
	if len(allowPolicies) > 0 {
		rbacProto := t.mergeAllowPoliciesToRBAC(allowPolicies)
		rbacPerRouteProto := &rbacv3.RBACPerRoute{
			Rbac: rbacProto,
		}
		rbacTypedConfig, err := anypb.New(rbacPerRouteProto)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal RBACPerRoute proto: %w", err)
		}
		perFilterConfig[constants.BackendAllowRBACFilterName] = rbacTypedConfig
	}

	return perFilterConfig, nil
}

// buildRBACConfigWithCommonPolicies generates an RBAC config for an AccessPolicy.
// It includes the common policies needed for MCP session management to avoid blocking basic operations.
func (t *Translator) buildRBACConfigWithCommonPolicies(accessPolicy *agenticv1alpha2.XAccessPolicy) *rbacv3.RBAC {
	return t.translateAccessPolicyToRBAC(accessPolicy)
}

func (t *Translator) mergeAllowPoliciesToRBAC(policies []*agenticv1alpha2.XAccessPolicy) *rbacv3.RBAC {
	rbacConfig := &rbacv3.RBAC{}
	hadRules := false

	for _, policy := range policies {
		for _, rule := range policy.Spec.Rules {
			hadRules = true
			policyName := fmt.Sprintf("%s-%s", policy.Name, rule.Name)
			rbacPolicy := t.translateAccessRuleToRBACPolicy(policy.Namespace, rule, false)
			if rbacPolicy == nil {
				continue
			}

			addPolicyToRBACRules(rbacConfig, policyName, rbacPolicy)
			addPolicyToRBACShadowRules(rbacConfig, policyName, rbacPolicy)
		}
	}

	// Rules existed but all were skipped: deny-all. A nil Rules means allow-all in Envoy.
	if hadRules && rbacConfig.GetRules() == nil {
		rbacConfig.Rules = &rbacconfigv3.RBAC{Action: rbacconfigv3.RBAC_ALLOW, Policies: map[string]*rbacconfigv3.Policy{}}
	}
	return rbacConfig
}

// findAccessPoliciesForTarget finds all AccessPolicies that target the given resource.
// It returns only accepted policies.
// TODO: Indexing AccessPolicies by their target refs for more efficient lookups.
// https://github.com/kubernetes-sigs/kube-agentic-networking/issues/168
func (t *Translator) findAccessPoliciesForTarget(group, kind, namespace, name string) ([]*agenticv1alpha2.XAccessPolicy, error) {
	// List all AccessPolicies in the target's namespace.
	allAccessPolicies, err := t.accessPolicyLister.XAccessPolicies(namespace).List(labels.Everything())
	if err != nil {
		return nil, fmt.Errorf("failed to list AccessPolicies in namespace %s: %w", namespace, err)
	}

	var policies []*agenticv1alpha2.XAccessPolicy
	for _, accessPolicy := range allAccessPolicies {
		// Only consider policies that have been accepted by the controller.
		if !helpersv1alpha2.IsXAccessPolicyAccepted(accessPolicy) {
			continue
		}

		for _, targetRef := range accessPolicy.Spec.TargetRefs {
			if string(targetRef.Group) == group && string(targetRef.Kind) == kind && string(targetRef.Name) == name {
				policies = append(policies, accessPolicy)
				break
			}
		}
	}

	// Sort policies by action first (ExternalAuth before Allow), then creation timestamp (oldest first). Break ties by name for deterministic output.
	sort.Slice(policies, func(i, j int) bool {
		if policies[i].Spec.Action != policies[j].Spec.Action {
			return policies[i].Spec.Action == agenticv1alpha2.ActionTypeExternalAuth
		}
		if policies[i].CreationTimestamp.Time.Equal(policies[j].CreationTimestamp.Time) {
			return policies[i].Name < policies[j].Name
		}
		return policies[i].CreationTimestamp.Time.Before(policies[j].CreationTimestamp.Time)
	})

	return policies, nil
}

// convertSAtoSPIFFEID constructs a standard SPIFFE ID for a Kubernetes ServiceAccount.
// Format: spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>
func convertSAtoSPIFFEID(trustDomain, namespace, saName string) string {
	return fmt.Sprintf(constants.SpiffeIDFormat, trustDomain, namespace, saName)
}

func (t *Translator) translateAccessPolicyToRBAC(accessPolicy *agenticv1alpha2.XAccessPolicy) *rbacv3.RBAC {
	rbacConfig := &rbacv3.RBAC{}

	if len(accessPolicy.Spec.Rules) == 0 {
		if accessPolicy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth && accessPolicy.Spec.ExternalAuth != nil {
			hash, err := externalAuthUniqueID(accessPolicy.Spec.ExternalAuth)
			if err != nil {
				klog.Errorf("Failed to generate unique ID for externalAuth config in AccessPolicy %s/%s: %v", accessPolicy.Namespace, accessPolicy.Name, err)
				return rbacConfig
			}
			rbacConfig.ShadowRulesStatPrefix = fmt.Sprintf("%s_%s_", constants.ExternalAuthzShadowRulePrefix, hash)

			rbacPolicy := &rbacconfigv3.Policy{
				Principals:  []*rbacconfigv3.Principal{buildAnyPrincipal()},
				Permissions: []*rbacconfigv3.Permission{buildAnyPermission()},
			}

			policyName := accessPolicy.Name // Use policy name as rule name

			addPolicyToRBACShadowRules(rbacConfig, policyName, rbacPolicy)

			// Ensure the regular Rules section transparently allows all traffic through so that secondary policies evaluate non-matching streams.
			allowAllPolicy := &rbacconfigv3.Policy{
				Principals:  []*rbacconfigv3.Principal{buildAnyPrincipal()},
				Permissions: []*rbacconfigv3.Permission{buildAnyPermission()},
			}
			addPolicyToRBACRules(rbacConfig, policyName, allowAllPolicy)
		}
		return rbacConfig
	}

	// Each AccessRule in the XAccessPolicy is translated into a named policy within the Envoy RBAC filter.
	for _, rule := range accessPolicy.Spec.Rules {
		policyName := rule.Name

		extAuthGate := accessPolicy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth && accessPolicy.Spec.ExternalAuth != nil
		rbacPolicy := t.translateAccessRuleToRBACPolicy(accessPolicy.Namespace, rule, extAuthGate)
		if rbacPolicy == nil {
			continue
		}

		// Shadow rules serve two purposes depending on the action type:
		// - ExternalAuth: RBAC_DENY shadow rules write dynamic metadata used as a gate to fire the ext_authz call.
		// - Allow: RBAC_ALLOW shadow rules mirror enforcement so shadow stats expose which rule matched for tracing.
		// Handle ExternalAuth at policy level
		if accessPolicy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth && accessPolicy.Spec.ExternalAuth != nil {
			hash, err := externalAuthUniqueID(accessPolicy.Spec.ExternalAuth)
			if err != nil {
				klog.Errorf("Failed to generate unique ID for externalAuth config in AccessPolicy %s/%s: %v", accessPolicy.Namespace, accessPolicy.Name, err)
				continue
			}
			rbacConfig.ShadowRulesStatPrefix = fmt.Sprintf("%s_%s_", constants.ExternalAuthzShadowRulePrefix, hash)

			// Ensure permissions is never empty for shadow rule too.
			// Spec guidance: If omitted, all access from the specified source is allowed.
			if len(rbacPolicy.GetPermissions()) == 0 {
				rbacPolicy.Permissions = []*rbacconfigv3.Permission{buildAnyPermission()}
			}

			addPolicyToRBACShadowRulesForExtAuth(rbacConfig, policyName, rbacPolicy)
			// Ensure the regular Rules section transparently allows all traffic through so that secondary policies evaluate non-matching streams.
			allowAllPolicy := &rbacconfigv3.Policy{
				Principals:  []*rbacconfigv3.Principal{buildAnyPrincipal()},
				Permissions: []*rbacconfigv3.Permission{buildAnyPermission()},
			}
			addPolicyToRBACRules(rbacConfig, policyName, allowAllPolicy)
		} else {
			// Action is Allow
			// Ensure permissions is never empty to satisfy Envoy's schema validation (min_items: 1).
			// Spec guidance: If omitted, all access from the specified source is allowed.
			if len(rbacPolicy.GetPermissions()) == 0 {
				rbacPolicy.Permissions = []*rbacconfigv3.Permission{buildAnyPermission()}
			}
			addPolicyToRBACRules(rbacConfig, policyName, rbacPolicy)
			addPolicyToRBACShadowRules(rbacConfig, policyName, rbacPolicy)
		}
	}

	// Rules were declared but none could be translated: deny-all. A nil Rules means allow-all in Envoy
	// (and, for ExternalAuth, would skip the ext_authz call entirely).
	if rbacConfig.GetRules() == nil {
		rbacConfig.Rules = &rbacconfigv3.RBAC{Action: rbacconfigv3.RBAC_ALLOW, Policies: map[string]*rbacconfigv3.Policy{}}
	}
	return rbacConfig
}

// translateAccessRuleToRBACPolicy translates rule into an RBAC policy. extAuthGate
// is true when the policy only decides whether ext_authz runs; see translateHTTPPathMatch.
func (t *Translator) translateAccessRuleToRBACPolicy(policyNamespace string, rule agenticv1alpha2.AccessRule, extAuthGate bool) *rbacconfigv3.Policy {
	source := t.ruleSourceToPrincipalName(policyNamespace, rule.Source)

	var principalIDs []*rbacconfigv3.Principal
	if source != "" {
		principalIDs = append(principalIDs, &rbacconfigv3.Principal{
			Identifier: &rbacconfigv3.Principal_Authenticated_{
				Authenticated: &rbacconfigv3.Principal_Authenticated{
					PrincipalName: &matcherv3.StringMatcher{
						MatchPattern: &matcherv3.StringMatcher_Exact{Exact: source},
					},
				},
			},
		})
	}
	if len(principalIDs) == 0 {
		principalIDs = []*rbacconfigv3.Principal{buildAnyPrincipal()}
	}

	rbacPolicy := &rbacconfigv3.Policy{
		Principals: principalIDs,
	}

	// Fail closed: never translate a malformed authorization block into allow-any.
	if err := ValidateRule(rule); err != nil {
		klog.Errorf("Skipping rule %q: %v", rule.Name, err)
		return nil
	}

	var authPerms []*rbacconfigv3.Permission
	if rule.Authorization != nil {
		switch rule.Authorization.Type {
		case agenticv1alpha2.AuthorizationRuleTypeInline:
			httpPerm := translateInlineAttributesToRBACPermission(rule.Authorization, extAuthGate)
			if httpPerm == nil {
				klog.Errorf("Skipping rule %q: inline authorization produced no permission", rule.Name)
				return nil
			}
			authPerms = []*rbacconfigv3.Permission{httpPerm}
		case agenticv1alpha2.AuthorizationRuleTypeCEL:
			if rule.Authorization.CEL != nil {
				ast, err := CompileCelExpression(rule.Authorization.CEL.Expression)
				if err != nil {
					klog.Errorf("Failed to compile CEL expression %q: %v", rule.Authorization.CEL.Expression, err)
					return nil
				}
				rbacPolicy.Condition = ast.Expr()
				authPerms = []*rbacconfigv3.Permission{buildToolsCallMethodPermission()}
			}
		}
	}

	if len(authPerms) == 0 {
		if rule.Authorization != nil {
			klog.Errorf("Skipping rule %q: authorization produced no permissions", rule.Name)
			return nil
		}
		rbacPolicy.Permissions = []*rbacconfigv3.Permission{buildAnyPermission()}
	} else {
		rbacPolicy.Permissions = authPerms
	}

	return rbacPolicy
}

func translateInlineAttributesToRBACPermission(auth *agenticv1alpha2.AuthorizationRule, extAuthGate bool) *rbacconfigv3.Permission {
	if auth == nil {
		return nil
	}

	var rules []*rbacconfigv3.Permission

	// 1. Methods
	if len(auth.Methods) > 0 {
		var methodRules []*rbacconfigv3.Permission
		for _, method := range auth.Methods {
			methodRules = append(methodRules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_Header{
					Header: &routev3.HeaderMatcher{
						Name: ":method",
						HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
							StringMatch: &matcherv3.StringMatcher{
								MatchPattern: &matcherv3.StringMatcher_Exact{Exact: string(method)},
							},
						},
					},
				},
			})
		}
		if len(methodRules) == 1 {
			rules = append(rules, methodRules[0])
		} else {
			rules = append(rules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_OrRules{
					OrRules: &rbacconfigv3.Permission_Set{Rules: methodRules},
				},
			})
		}
	}

	// 2. Paths
	if len(auth.Paths) > 0 {
		var pathRules []*rbacconfigv3.Permission
		for _, path := range auth.Paths {
			if sm := translateHTTPPathMatch(path, extAuthGate); sm != nil {
				pathRules = append(pathRules, &rbacconfigv3.Permission{
					Rule: &rbacconfigv3.Permission_UrlPath{
						UrlPath: &matcherv3.PathMatcher{
							Rule: &matcherv3.PathMatcher_Path{Path: sm},
						},
					},
				})
			}
		}
		if len(pathRules) == 1 {
			rules = append(rules, pathRules[0])
		} else if len(pathRules) > 1 {
			rules = append(rules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_OrRules{
					OrRules: &rbacconfigv3.Permission_Set{Rules: pathRules},
				},
			})
		}
	}

	// 3. Hosts
	if len(auth.Hosts) > 0 {
		var hostRules []*rbacconfigv3.Permission
		for _, host := range auth.Hosts {
			hostRules = append(hostRules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_Header{
					Header: &routev3.HeaderMatcher{
						Name: ":authority",
						HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
							StringMatch: &matcherv3.StringMatcher{
								MatchPattern: &matcherv3.StringMatcher_Exact{Exact: string(host)},
							},
						},
					},
				},
			})
		}
		if len(hostRules) == 1 {
			rules = append(rules, hostRules[0])
		} else if len(hostRules) > 1 {
			rules = append(rules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_OrRules{
					OrRules: &rbacconfigv3.Permission_Set{Rules: hostRules},
				},
			})
		}
	}

	// 4. Ports
	if len(auth.Ports) > 0 {
		var portRules []*rbacconfigv3.Permission
		for _, port := range auth.Ports {
			if port < 0 {
				continue
			}
			portRules = append(portRules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_DestinationPort{
					DestinationPort: uint32(port),
				},
			})
		}
		if len(portRules) == 1 {
			rules = append(rules, portRules[0])
		} else {
			rules = append(rules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_OrRules{
					OrRules: &rbacconfigv3.Permission_Set{Rules: portRules},
				},
			})
		}
	}

	// 5. Headers (AND across headers)
	for _, h := range auth.Headers {
		if hm := translateHTTPHeaderMatch(h); hm != nil {
			rules = append(rules, &rbacconfigv3.Permission{
				Rule: &rbacconfigv3.Permission_Header{Header: hm},
			})
		}
	}

	if len(rules) == 0 {
		return nil
	}
	if len(rules) == 1 {
		return rules[0]
	}
	return &rbacconfigv3.Permission{
		Rule: &rbacconfigv3.Permission_AndRules{
			AndRules: &rbacconfigv3.Permission_Set{Rules: rules},
		},
	}
}

// translateHTTPPathMatch translates a path match into an Envoy string matcher.
//
// extAuthGate is true when the matcher only decides whether ext_authz runs.
// There a PathPrefix stays a plain string prefix: matching too much only calls
// ext_authz more often, while matching element by element would let paths such
// as "/admin%2Fx" or "/admin;x" skip ext_authz.
func translateHTTPPathMatch(path gatewayv1.HTTPPathMatch, extAuthGate bool) *matcherv3.StringMatcher {
	val := ""
	if path.Value != nil {
		val = *path.Value
	}
	sm := &matcherv3.StringMatcher{}
	matchType := gatewayv1.PathMatchPathPrefix
	if path.Type != nil {
		matchType = *path.Type
	}
	switch matchType {
	case gatewayv1.PathMatchExact:
		sm.MatchPattern = &matcherv3.StringMatcher_Exact{Exact: val}
	case gatewayv1.PathMatchPathPrefix:
		// Gateway API matches PathPrefix element by element: "/api" matches
		// "/api" and "/api/v1" but not "/apiv2", and a trailing "/" is ignored.
		// A plain string prefix would also match "/apiv2", so match the prefix
		// itself or the prefix followed by "/". Envoy's regex matches the whole path.
		trimmed := strings.TrimSuffix(val, "/")
		switch {
		case trimmed == "":
			sm.MatchPattern = &matcherv3.StringMatcher_Prefix{Prefix: "/"}
		case extAuthGate:
			sm.MatchPattern = &matcherv3.StringMatcher_Prefix{Prefix: trimmed}
		default:
			sm.MatchPattern = &matcherv3.StringMatcher_SafeRegex{
				SafeRegex: &matcherv3.RegexMatcher{
					EngineType: &matcherv3.RegexMatcher_GoogleRe2{GoogleRe2: &matcherv3.RegexMatcher_GoogleRE2{}},
					Regex:      regexp.QuoteMeta(trimmed) + "(/.*)?",
				},
			}
		}
	case gatewayv1.PathMatchRegularExpression:
		sm.MatchPattern = &matcherv3.StringMatcher_SafeRegex{
			SafeRegex: &matcherv3.RegexMatcher{
				EngineType: &matcherv3.RegexMatcher_GoogleRe2{GoogleRe2: &matcherv3.RegexMatcher_GoogleRE2{}},
				Regex:      val,
			},
		}
	default:
		return nil
	}
	return sm
}

func translateHTTPHeaderMatch(header gatewayv1.HTTPHeaderMatch) *routev3.HeaderMatcher {
	sm := &matcherv3.StringMatcher{}
	matchType := gatewayv1.HeaderMatchExact
	if header.Type != nil {
		matchType = *header.Type
	}
	switch matchType {
	case gatewayv1.HeaderMatchExact:
		sm.MatchPattern = &matcherv3.StringMatcher_Exact{Exact: header.Value}
	case gatewayv1.HeaderMatchRegularExpression:
		sm.MatchPattern = &matcherv3.StringMatcher_SafeRegex{
			SafeRegex: &matcherv3.RegexMatcher{
				EngineType: &matcherv3.RegexMatcher_GoogleRe2{GoogleRe2: &matcherv3.RegexMatcher_GoogleRE2{}},
				Regex:      header.Value,
			},
		}
	default:
		return nil
	}
	return &routev3.HeaderMatcher{
		Name:                 string(header.Name),
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: sm},
	}
}

// ruleSourceToPrincipalName converts an AccessRule source into a SPIFFE ID string.
func (t *Translator) ruleSourceToPrincipalName(policyNamespace string, source *agenticv1alpha2.AccessRuleSource) string {
	if source == nil {
		return "" // no source: caller treats "" as any principal
	}
	switch source.Type {
	case agenticv1alpha2.AuthorizationSourceTypeSPIFFE:
		if source.SPIFFE != nil {
			return string(*source.SPIFFE)
		}
	case agenticv1alpha2.AuthorizationSourceTypeServiceAccount:
		if source.ServiceAccount != nil {
			ns := source.ServiceAccount.Namespace
			if ns == "" {
				ns = policyNamespace
			}
			// Convert K8s ServiceAccount to SPIFFE ID
			return convertSAtoSPIFFEID(t.agenticIdentityTrustDomain, ns, source.ServiceAccount.Name)
		}
	}
	return ""
}

// addPolicyToRBACRules mutates the RBAC config by adding the given policy to the Rules section with the specified name.
func addPolicyToRBACRules(rbacConfig *rbacv3.RBAC, policyName string, policy *rbacconfigv3.Policy) {
	if rbacConfig.GetRules() == nil {
		rbacConfig.Rules = &rbacconfigv3.RBAC{
			Action:   rbacconfigv3.RBAC_ALLOW,
			Policies: map[string]*rbacconfigv3.Policy{},
		}
	}
	rbacConfig.Rules.Policies[policyName] = policy
}

// addPolicyToRBACShadowRules adds the policy to ShadowRules with RBAC_ALLOW, mirroring enforcement so shadow stats
// expose the matching rule for tracing.
func addPolicyToRBACShadowRules(rbacConfig *rbacv3.RBAC, policyName string, policy *rbacconfigv3.Policy) {
	if rbacConfig.GetShadowRules() == nil {
		rbacConfig.ShadowRules = &rbacconfigv3.RBAC{
			Action:   rbacconfigv3.RBAC_ALLOW,
			Policies: map[string]*rbacconfigv3.Policy{},
		}
	}
	rbacConfig.ShadowRules.Policies[policyName] = policy
}

// addPolicyToRBACShadowRulesForExtAuth uses RBAC_DENY to trigger ext_authz from emitted stats.
func addPolicyToRBACShadowRulesForExtAuth(rbacConfig *rbacv3.RBAC, policyName string, policy *rbacconfigv3.Policy) {
	if rbacConfig.GetShadowRules() == nil {
		rbacConfig.ShadowRules = &rbacconfigv3.RBAC{
			Action:   rbacconfigv3.RBAC_DENY,
			Policies: map[string]*rbacconfigv3.Policy{},
		}
	}
	rbacConfig.ShadowRules.Policies[policyName] = policy
}

// buildAllowMCPSessionClosePolicy creates the RBAC policy that allows agents to close MCP sessions.
func buildAllowMCPSessionClosePolicy() *rbacconfigv3.Policy {
	return &rbacconfigv3.Policy{
		Principals: []*rbacconfigv3.Principal{
			{
				Identifier: &rbacconfigv3.Principal_AndIds{
					AndIds: &rbacconfigv3.Principal_Set{
						Ids: []*rbacconfigv3.Principal{
							{ // Condition 1: The HTTP method must be DELETE
								Identifier: &rbacconfigv3.Principal_Header{
									Header: &routev3.HeaderMatcher{
										Name: ":method",
										HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
											StringMatch: &matcherv3.StringMatcher{
												MatchPattern: &matcherv3.StringMatcher_Exact{Exact: "DELETE"},
											},
										},
									},
								},
							},
							{ // Condition 2: The 'mcp-session-id' header must exist
								Identifier: &rbacconfigv3.Principal_Header{
									Header: &routev3.HeaderMatcher{Name: constants.MCPSessionIDHeader, HeaderMatchSpecifier: &routev3.HeaderMatcher_PresentMatch{PresentMatch: true}},
								},
							},
						},
					},
				},
			},
		},
		Permissions: []*rbacconfigv3.Permission{buildAnyPermission()},
	}
}

func buildAnyPermission() *rbacconfigv3.Permission {
	return &rbacconfigv3.Permission{
		Rule: &rbacconfigv3.Permission_Any{
			Any: true,
		},
	}
}

func buildToolsCallMethodPermission() *rbacconfigv3.Permission {
	return &rbacconfigv3.Permission{
		Rule: &rbacconfigv3.Permission_SourcedMetadata{
			SourcedMetadata: &rbacconfigv3.SourcedMetadata{
				MetadataMatcher: &matcherv3.MetadataMatcher{
					Filter: constants.MCPProxyFilterName,
					Path:   []*matcherv3.MetadataMatcher_PathSegment{{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: "method"}}},
					Value:  &matcherv3.ValueMatcher{MatchPattern: &matcherv3.ValueMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: constants.ToolsCallMethod}}}},
				},
			},
		},
	}
}

func buildAnyPrincipal() *rbacconfigv3.Principal {
	return &rbacconfigv3.Principal{
		Identifier: &rbacconfigv3.Principal_Any{
			Any: true,
		},
	}
}

// buildAllowAnyoneToInitializeAndListToolsPolicy creates the RBAC policy that allows anyone to
// initialize a session and list available tools.
func buildAllowAnyoneToInitializeAndListToolsPolicy() *rbacconfigv3.Policy {
	return &rbacconfigv3.Policy{
		Principals: []*rbacconfigv3.Principal{buildAnyPrincipal()},
		Permissions: []*rbacconfigv3.Permission{
			{
				Rule: &rbacconfigv3.Permission_AndRules{
					AndRules: &rbacconfigv3.Permission_Set{
						Rules: []*rbacconfigv3.Permission{
							{
								Rule: &rbacconfigv3.Permission_SourcedMetadata{
									SourcedMetadata: &rbacconfigv3.SourcedMetadata{
										MetadataMatcher: &matcherv3.MetadataMatcher{
											Filter: constants.MCPProxyFilterName,
											Path:   []*matcherv3.MetadataMatcher_PathSegment{{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: "method"}}},
											Value: &matcherv3.ValueMatcher{
												MatchPattern: &matcherv3.ValueMatcher_OrMatch{
													OrMatch: &matcherv3.OrMatcher{
														ValueMatchers: []*matcherv3.ValueMatcher{
															{MatchPattern: &matcherv3.ValueMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: constants.InitializeMethod}}}},
															{MatchPattern: &matcherv3.ValueMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: constants.InitializedMethod}}}},
															{MatchPattern: &matcherv3.ValueMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: constants.ToolsListMethod}}}},
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// This policy explicitly allows GET requests for streamable HTTP transports.
// In the MCP protocol, after an initial POST handshake, a long-lived GET request
// is established to receive server-sent events (SSE). Without this rule, the RBAC
// filter would implicitly deny these GET requests, leading to a 403 Forbidden error.
// https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#streamable-http
func buildAllowHTTPGetPolicy() *rbacconfigv3.Policy {
	return &rbacconfigv3.Policy{
		Principals: []*rbacconfigv3.Principal{buildAnyPrincipal()},
		Permissions: []*rbacconfigv3.Permission{
			{
				Rule: &rbacconfigv3.Permission_Header{
					Header: &routev3.HeaderMatcher{
						Name: ":method",
						HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
							StringMatch: &matcherv3.StringMatcher{
								MatchPattern: &matcherv3.StringMatcher_Exact{Exact: "GET"},
							},
						},
					},
				},
			},
		},
	}
}
