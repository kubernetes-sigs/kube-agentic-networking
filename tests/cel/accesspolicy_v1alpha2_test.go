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

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
)

func TestValidateXAccessPolicyV1Alpha2(t *testing.T) {
	ctx := context.Background()
	basePolicy := v1alpha2.XAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-v1alpha2",
			Namespace: metav1.NamespaceDefault,
		},
		Spec: v1alpha2.AccessPolicySpec{
			TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{
				{
					LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
						Group: "gateway.networking.k8s.io",
						Kind:  "Gateway",
						Name:  "my-gateway",
					},
				},
			},
			Action: v1alpha2.ActionTypeAllow,
			Rules: []v1alpha2.AccessRule{
				{
					Name: "rule-1",
					Source: &v1alpha2.AccessRuleSource{
						Type: v1alpha2.AuthorizationSourceTypeServiceAccount,
						ServiceAccount: &v1alpha2.AuthorizationSourceServiceAccount{
							Name: "sa-1",
						},
					},
				},
			},
		},
	}

	testCases := []struct {
		desc       string
		mutate     func(p *v1alpha2.XAccessPolicy)
		wantErrors []string
	}{
		{
			desc: "valid policy with Allow action",
			mutate: func(_ *v1alpha2.XAccessPolicy) {
			},
		},
		{
			desc: "Inline rule without any matcher is rejected",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type: v1alpha2.AuthorizationRuleTypeInline,
				}
			},
			wantErrors: []string{"at least one of methods, paths, headers, hosts or ports must be specified"},
		},
		{
			desc: "Inline rule with a single method matcher is accepted",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type:    v1alpha2.AuthorizationRuleTypeInline,
					Methods: []gwapiv1.HTTPMethod{"GET"},
				}
			},
		},
		{
			desc: "heterogeneous target kinds",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.TargetRefs = append(p.Spec.TargetRefs, gwapiv1.LocalPolicyTargetReferenceWithSectionName{
					LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
						Group: "agentic.networking.x-k8s.io",
						Kind:  "XBackend",
						Name:  "my-backend",
					},
				})
			},
			wantErrors: []string{"All targetRefs must have the same Group and Kind"},
		},
		{
			desc: "same target kind but heterogeneous groups",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.TargetRefs = append(p.Spec.TargetRefs, gwapiv1.LocalPolicyTargetReferenceWithSectionName{
					LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
						Group: "example.com",
						Kind:  "Gateway",
						Name:  "other-gateway",
					},
				})
			},
			wantErrors: []string{"All targetRefs must have the same Group and Kind"},
		},
		{
			desc: "valid policy with ExternalAuth action",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Action = v1alpha2.ActionTypeExternalAuth
				p.Spec.ExternalAuth = &gwapiv1.HTTPExternalAuthFilter{
					ExternalAuthProtocol: gwapiv1.HTTPRouteExternalAuthGRPCProtocol,
					BackendRef: gwapiv1.BackendObjectReference{
						Name: "ext-auth-svc",
						Port: ptrTo(gwapiv1.PortNumber(50051)),
					},
					GRPCAuthConfig: &gwapiv1.GRPCAuthConfig{},
				}
			},
		},
		{
			desc: "missing externalAuth when Action is ExternalAuth",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Action = v1alpha2.ActionTypeExternalAuth
			},
			wantErrors: []string{"externalAuth must be specified when action is set to 'ExternalAuth'"},
		},
		{
			desc: "externalAuth set when Action is Allow",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.ExternalAuth = &gwapiv1.HTTPExternalAuthFilter{
					ExternalAuthProtocol: gwapiv1.HTTPRouteExternalAuthGRPCProtocol,
					BackendRef: gwapiv1.BackendObjectReference{
						Name: "ext-auth-svc",
						Port: ptrTo(gwapiv1.PortNumber(50051)),
					},
					GRPCAuthConfig: &gwapiv1.GRPCAuthConfig{},
				}
			},
			wantErrors: []string{"externalAuth must not be specified when action is not 'ExternalAuth'"},
		},
		{
			desc: "duplicate rule names",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules = append(p.Spec.Rules, v1alpha2.AccessRule{
					Name: "rule-1",
					Source: &v1alpha2.AccessRuleSource{
						Type: v1alpha2.AuthorizationSourceTypeServiceAccount,
						ServiceAccount: &v1alpha2.AuthorizationSourceServiceAccount{
							Name: "sa-2",
						},
					},
				})
			},
			wantErrors: []string{"AccessRule names must be unique"},
		},
		{
			desc: "rule with neither source nor authorization",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules = []v1alpha2.AccessRule{
					{Name: "rule-1"},
				}
			},
			wantErrors: []string{"rule must specify at least one of source or authorization"},
		},
		{
			desc: "rule with only authorization and no source",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules = []v1alpha2.AccessRule{
					{
						Name: "rule-1",
						Authorization: &v1alpha2.AuthorizationRule{
							Type: v1alpha2.AuthorizationRuleTypeCEL,
							CEL: &v1alpha2.AccessPolicyCELRule{
								Expression: "true",
							},
						},
					},
				}
			},
		},
		{
			desc: "invalid SPIFFE ID pattern",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				spiffe := v1alpha2.AuthorizationSourceSPIFFE("not-a-spiffe-id")
				p.Spec.Rules[0].Source = &v1alpha2.AccessRuleSource{
					Type:   v1alpha2.AuthorizationSourceTypeSPIFFE,
					SPIFFE: &spiffe,
				}
			},
			wantErrors: []string{"spec.rules[0].source.spiffe in body should match '^spiffe://[a-z0-9._-]{1,255}(?:/[A-Za-z0-9._-]+)+$'"},
		},
		{
			desc: "SPIFFE ID with dot-dot path segment",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				spiffe := v1alpha2.AuthorizationSourceSPIFFE("spiffe://trust.domain/../workload")
				p.Spec.Rules[0].Source = &v1alpha2.AccessRuleSource{
					Type:   v1alpha2.AuthorizationSourceTypeSPIFFE,
					SPIFFE: &spiffe,
				}
			},
			wantErrors: []string{"SPIFFE ID path must not contain '.' or '..' segments"},
		},
		{
			desc: "SPIFFE source with serviceAccount set",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				spiffe := v1alpha2.AuthorizationSourceSPIFFE("spiffe://trust.domain/workload")
				p.Spec.Rules[0].Source = &v1alpha2.AccessRuleSource{
					Type:   v1alpha2.AuthorizationSourceTypeSPIFFE,
					SPIFFE: &spiffe,
					ServiceAccount: &v1alpha2.AuthorizationSourceServiceAccount{
						Name: "sa-1",
					},
				}
			},
			wantErrors: []string{"serviceAccount must be specified when type is 'ServiceAccount' and must not be specified otherwise"},
		},
		{
			desc: "ServiceAccount source with spiffe set",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				spiffe := v1alpha2.AuthorizationSourceSPIFFE("spiffe://trust.domain/workload")
				p.Spec.Rules[0].Source = &v1alpha2.AccessRuleSource{
					Type:           v1alpha2.AuthorizationSourceTypeServiceAccount,
					SPIFFE:         &spiffe,
					ServiceAccount: &v1alpha2.AuthorizationSourceServiceAccount{Name: "sa-1"},
				}
			},
			wantErrors: []string{"spiffe must be specified when type is 'SPIFFE' and must not be specified otherwise"},
		},
		{
			desc: "valid SPIFFE ID",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				spiffe := v1alpha2.AuthorizationSourceSPIFFE("spiffe://trust.domain/workload")
				p.Spec.Rules[0].Source = &v1alpha2.AccessRuleSource{
					Type:   v1alpha2.AuthorizationSourceTypeSPIFFE,
					SPIFFE: &spiffe,
				}
			},
		},
		{
			desc: "rule name too long",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Name = strings.Repeat("a", 64)
			},
			wantErrors: []string{"may not be more than 63 bytes"},
		},
		{
			desc: "too many targets",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				for i := 0; i < 10; i++ {
					p.Spec.TargetRefs = append(p.Spec.TargetRefs, gwapiv1.LocalPolicyTargetReferenceWithSectionName{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: "gateway.networking.k8s.io",
							Kind:  "Gateway",
							Name:  gwapiv1.ObjectName(fmt.Sprintf("my-gateway-%d", i)),
						},
					})
				}
			},
			wantErrors: []string{"must have at most 10 items"},
		},
		{
			desc: "too many rules",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				for i := 0; i < 10; i++ {
					p.Spec.Rules = append(p.Spec.Rules, v1alpha2.AccessRule{
						Name: fmt.Sprintf("rule-%d", i+2),
						Source: &v1alpha2.AccessRuleSource{
							Type: v1alpha2.AuthorizationSourceTypeServiceAccount,
							ServiceAccount: &v1alpha2.AuthorizationSourceServiceAccount{
								Name: "sa-1",
							},
						},
					})
				}
			},
			wantErrors: []string{"must have at most 10 items"},
		},
		{
			desc: "CEL type with inline methods set",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type:    v1alpha2.AuthorizationRuleTypeCEL,
					Methods: []gwapiv1.HTTPMethod{"GET"},
					CEL: &v1alpha2.AccessPolicyCELRule{
						Expression: "true",
					},
				}
			},
			wantErrors: []string{"methods, paths, headers, hosts and ports must not be specified when type is set to 'CEL'"},
		},
		{
			desc: "duplicate header names with different cases",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type: v1alpha2.AuthorizationRuleTypeInline,
					Headers: []gwapiv1.HTTPHeaderMatch{
						{Name: "X-Foo", Value: "bar"},
						{Name: "x-foo", Value: "baz"},
					},
				}
			},
			wantErrors: []string{"header names must be unique (case-insensitive)"},
		},
		{
			desc: "port out of range",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type:  v1alpha2.AuthorizationRuleTypeInline,
					Ports: []gwapiv1.PortNumber{0},
				}
			},
			wantErrors: []string{"ports must be between 1 and 65535"},
		},
		{
			desc: "valid ports",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type:  v1alpha2.AuthorizationRuleTypeInline,
					Ports: []gwapiv1.PortNumber{443, 8443},
				}
			},
		},
		{
			desc: "valid CEL authorization",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type: v1alpha2.AuthorizationRuleTypeCEL,
					CEL: &v1alpha2.AccessPolicyCELRule{
						Expression: "request.mcp.tool_name.startsWith('verify_')",
					},
				}
			},
		},
		{
			desc: "missing cel field for CEL type",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type: v1alpha2.AuthorizationRuleTypeCEL,
				}
			},
			wantErrors: []string{"cel must be specified when type is set to 'CEL'"},
		},
		{
			desc: "cel specified for Inline type",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules[0].Authorization = &v1alpha2.AuthorizationRule{
					Type: v1alpha2.AuthorizationRuleTypeInline,
					CEL: &v1alpha2.AccessPolicyCELRule{
						Expression: "true",
					},
				}
			},
			wantErrors: []string{"cel must not be specified when type is set to 'Inline'"},
		},
		{
			desc: "valid policy with empty rules",
			mutate: func(p *v1alpha2.XAccessPolicy) {
				p.Spec.Rules = nil
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			p := basePolicy.DeepCopy()
			p.Name = fmt.Sprintf("foo-%v", time.Now().UnixNano())

			if tc.mutate != nil {
				tc.mutate(p)
			}
			err := k8sClient.Create(ctx, p)

			if (len(tc.wantErrors) != 0) != (err != nil) {
				t.Fatalf("Unexpected response while creating XAccessPolicy; got err=\n%v\n;want error=%v", err, tc.wantErrors != nil)
			}

			if err != nil {
				var missingErrorStrings []string
				for _, wantError := range tc.wantErrors {
					if !celErrorStringMatches(err.Error(), wantError) {
						missingErrorStrings = append(missingErrorStrings, wantError)
					}
				}
				if len(missingErrorStrings) != 0 {
					t.Errorf("Unexpected response while creating XAccessPolicy; got err=\n%v\n;missing strings within error=%q", err, missingErrorStrings)
				}
			}
		})
	}
}
