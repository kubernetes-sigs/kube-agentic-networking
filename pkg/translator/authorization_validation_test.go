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

package translator

import (
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	agenticv1alpha2 "sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
)

func TestValidateAuthorization(t *testing.T) {
	tests := []struct {
		name    string
		auth    *agenticv1alpha2.AuthorizationRule
		wantErr bool
	}{
		{"nil authorization allows all", nil, false},
		{"inline without matchers", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeInline}, true},
		{"inline with empty headers", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeInline, Headers: []gatewayv1.HTTPHeaderMatch{}}, true},
		{"inline with ports only", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeInline, Ports: []gatewayv1.PortNumber{8080}}, false},
		{"inline with a header", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeInline, Headers: []gatewayv1.HTTPHeaderMatch{{Name: "x-example", Value: "v"}}}, false},
		{"cel without cel field", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeCEL}, true},
		{"cel with expression", &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeCEL, CEL: &agenticv1alpha2.AccessPolicyCELRule{Expression: "true"}}, false},
		{"unknown type", &agenticv1alpha2.AuthorizationRule{Type: "Bogus"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateAuthorization(tt.auth); (err != nil) != tt.wantErr {
				t.Fatalf("ValidateAuthorization() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestTranslateAccessRuleToRBACPolicyFailsClosed(t *testing.T) {
	tr := &Translator{}
	source := &agenticv1alpha2.AccessRuleSource{
		Type:           agenticv1alpha2.AuthorizationSourceTypeServiceAccount,
		ServiceAccount: &agenticv1alpha2.AuthorizationSourceServiceAccount{Name: "sa", Namespace: "ns"},
	}

	// Positive control: a well-formed rule from the same source translates.
	ok := agenticv1alpha2.AccessRule{Name: "ok", Source: source, Authorization: &agenticv1alpha2.AuthorizationRule{
		Type: agenticv1alpha2.AuthorizationRuleTypeInline, Methods: []gatewayv1.HTTPMethod{"GET"},
	}}
	if tr.translateAccessRuleToRBACPolicy("ns", ok, false) == nil {
		t.Fatal("expected the control rule to translate")
	}

	for name, auth := range map[string]*agenticv1alpha2.AuthorizationRule{
		"inline without matchers": {Type: agenticv1alpha2.AuthorizationRuleTypeInline},
		"cel without cel field":   {Type: agenticv1alpha2.AuthorizationRuleTypeCEL},
	} {
		t.Run(name, func(t *testing.T) {
			rule := agenticv1alpha2.AccessRule{Name: "bad", Source: source, Authorization: auth}
			if got := tr.translateAccessRuleToRBACPolicy("ns", rule, false); got != nil {
				t.Fatalf("expected the rule to be skipped, got %v", got)
			}
		})
	}
}

func TestTranslateAccessPolicyToRBACSkipsRulesWithMalformedAuthorization(t *testing.T) {
	const caller = "spiffe://example.com/ns/default/sa/caller"
	tests := []struct {
		name         string
		auth         *agenticv1alpha2.AuthorizationRule
		wantPolicies int
	}{
		{"control: inline with a method is translated", &agenticv1alpha2.AuthorizationRule{
			Type: agenticv1alpha2.AuthorizationRuleTypeInline, Methods: []gatewayv1.HTTPMethod{"GET"},
		}, 1},
		{"inline without matchers is skipped", &agenticv1alpha2.AuthorizationRule{
			Type: agenticv1alpha2.AuthorizationRuleTypeInline,
		}, 0},
		{"cel without cel field is skipped", &agenticv1alpha2.AuthorizationRule{
			Type: agenticv1alpha2.AuthorizationRuleTypeCEL,
		}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestAccessPolicy("policy-x", "default", "dummy", "Gateway", caller)
			p.Spec.Rules[0].Authorization = tc.auth
			tr := &Translator{agenticIdentityTrustDomain: testTrustDomain}
			rbac := tr.translateAccessPolicyToRBAC(p)
			if rbac.GetRules() == nil || rbac.GetRules().GetAction().String() != "ALLOW" {
				t.Fatalf("rules must be a non-nil ALLOW set (nil is allow-all in Envoy), got %v", rbac.GetRules())
			}
			if got := len(rbac.GetRules().GetPolicies()); got != tc.wantPolicies {
				t.Errorf("rules: got %d policies, want %d", got, tc.wantPolicies)
			}
			if got := len(rbac.GetShadowRules().GetPolicies()); got != tc.wantPolicies {
				t.Errorf("shadow rules: got %d policies, want %d", got, tc.wantPolicies)
			}
		})
	}
}

func TestTranslateAccessPolicyToRBACAllRulesInvalidDeniesAll(t *testing.T) {
	tr := &Translator{}
	for _, action := range []agenticv1alpha2.AccessPolicyActionType{
		agenticv1alpha2.ActionTypeAllow, agenticv1alpha2.ActionTypeExternalAuth,
	} {
		t.Run(string(action), func(t *testing.T) {
			spec := agenticv1alpha2.AccessPolicySpec{
				Action: action,
				Rules:  []agenticv1alpha2.AccessRule{{Name: "bad"}}, // no source, no authorization
			}
			if action == agenticv1alpha2.ActionTypeExternalAuth {
				spec.ExternalAuth = &gatewayv1.HTTPExternalAuthFilter{
					ExternalAuthProtocol: gatewayv1.HTTPRouteExternalAuthGRPCProtocol,
					BackendRef:           gatewayv1.BackendObjectReference{Name: "ext-auth-svc"},
					GRPCAuthConfig:       &gatewayv1.GRPCAuthConfig{},
				}
			}
			rbac := tr.translateAccessPolicyToRBAC(&agenticv1alpha2.XAccessPolicy{Spec: spec})
			if rbac.GetRules() == nil || rbac.GetRules().GetAction().String() != "ALLOW" {
				t.Fatalf("expected a non-nil ALLOW rule set, got %v", rbac.GetRules())
			}
			if n := len(rbac.GetRules().GetPolicies()); n != 0 {
				t.Fatalf("expected deny-all (no allow policies), got %d", n)
			}
		})
	}
}

func TestValidateRuleRejectsUnsafeInputs(t *testing.T) {
	get := []gatewayv1.HTTPMethod{"GET"}
	val, empty, badRe := "/x", "", "("
	pathRe := gatewayv1.PathMatchRegularExpression
	hdrRe := gatewayv1.HeaderMatchRegularExpression
	spiffe := agenticv1alpha2.AuthorizationSourceSPIFFE("spiffe://cluster.local/ns/a/sa/b")

	inline := func(a agenticv1alpha2.AuthorizationRule) agenticv1alpha2.AccessRule {
		a.Type = agenticv1alpha2.AuthorizationRuleTypeInline
		return agenticv1alpha2.AccessRule{Name: "r", Authorization: &a}
	}
	cel := func(expr string) agenticv1alpha2.AccessRule {
		return agenticv1alpha2.AccessRule{Name: "r", Authorization: &agenticv1alpha2.AuthorizationRule{
			Type: agenticv1alpha2.AuthorizationRuleTypeCEL,
			CEL:  &agenticv1alpha2.AccessPolicyCELRule{Expression: expr},
		}}
	}

	tests := []struct {
		name    string
		rule    agenticv1alpha2.AccessRule
		wantErr bool
	}{
		{"valid methods", inline(agenticv1alpha2.AuthorizationRule{Methods: get}), false},
		{"valid path", inline(agenticv1alpha2.AuthorizationRule{Paths: []gatewayv1.HTTPPathMatch{{Value: &val}}}), false},
		{"valid port", inline(agenticv1alpha2.AuthorizationRule{Ports: []gatewayv1.PortNumber{8080}}), false},
		{"valid cel", cel("true"), false},
		{"empty path value", inline(agenticv1alpha2.AuthorizationRule{Paths: []gatewayv1.HTTPPathMatch{{Value: &empty}}}), true},
		{"nil path value", inline(agenticv1alpha2.AuthorizationRule{Paths: []gatewayv1.HTTPPathMatch{{}}}), true},
		{"invalid path regex", inline(agenticv1alpha2.AuthorizationRule{Paths: []gatewayv1.HTTPPathMatch{{Type: &pathRe, Value: &badRe}}}), true},
		{"invalid header regex", inline(agenticv1alpha2.AuthorizationRule{Headers: []gatewayv1.HTTPHeaderMatch{{Name: "x", Type: &hdrRe, Value: "("}}}), true},
		{"port zero", inline(agenticv1alpha2.AuthorizationRule{Ports: []gatewayv1.PortNumber{0}}), true},
		{"port too large", inline(agenticv1alpha2.AuthorizationRule{Ports: []gatewayv1.PortNumber{70000}}), true},
		{"empty cel expression", cel(""), true},
		{"spiffe and serviceAccount both set", agenticv1alpha2.AccessRule{Name: "r", Source: &agenticv1alpha2.AccessRuleSource{
			Type:           agenticv1alpha2.AuthorizationSourceTypeSPIFFE,
			SPIFFE:         &spiffe,
			ServiceAccount: &agenticv1alpha2.AuthorizationSourceServiceAccount{Name: "sa"},
		}}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRule(tc.rule); (err != nil) != tc.wantErr {
				t.Fatalf("ValidateRule() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
