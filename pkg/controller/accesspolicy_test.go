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

package controller

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	agenticv0alpha0 "sigs.k8s.io/kube-agentic-networking/api/v0alpha0"
	agenticv1alpha2 "sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
	agenticclient "sigs.k8s.io/kube-agentic-networking/k8s/client/clientset/versioned/fake"
	agenticinformers "sigs.k8s.io/kube-agentic-networking/k8s/client/informers/externalversions"
	"sigs.k8s.io/kube-agentic-networking/pkg/helpers"
)

func TestIsPolicyUnderTargetLimit(t *testing.T) {
	ns := "test-ns"
	now := metav1.Now()
	earlier := metav1.NewTime(now.Add(-1 * time.Hour))

	tests := []struct {
		name          string
		existing      []runtime.Object
		currentPolicy *agenticv1alpha2.XAccessPolicy
		wantAccepted  bool
	}{
		{
			name: "under limit - single target",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "policy-1", Namespace: ns, CreationTimestamp: earlier},
					Spec: agenticv1alpha2.AccessPolicySpec{
						TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
							LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
								Group: gwapiv1.Group(agenticv0alpha0.GroupName),
								Kind:  "XBackend",
								Name:  "target-a",
							},
						}},
					},
				},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy-2", Namespace: ns, CreationTimestamp: now},
				Spec: agenticv1alpha2.AccessPolicySpec{
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: gwapiv1.Group(agenticv0alpha0.GroupName),
							Kind:  "XBackend",
							Name:  "target-a",
						},
					}},
				},
			},
			wantAccepted: true,
		},
		{
			name: "external auth conflict - secondary policy rejected",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "ext-auth-senior", Namespace: ns, CreationTimestamp: earlier},
					Spec: agenticv1alpha2.AccessPolicySpec{
						Action: agenticv1alpha2.ActionTypeExternalAuth,
						TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
							LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
								Group: gwapiv1.Group(agenticv0alpha0.GroupName),
								Kind:  "XBackend",
								Name:  "target-a",
							},
						}},
					},
				},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "ext-auth-junior", Namespace: ns, CreationTimestamp: now},
				Spec: agenticv1alpha2.AccessPolicySpec{
					Action: agenticv1alpha2.ActionTypeExternalAuth,
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: gwapiv1.Group(agenticv0alpha0.GroupName),
							Kind:  "XBackend",
							Name:  "target-a",
						},
					}},
				},
			},
			wantAccepted: false,
		},
		{
			name: "over limit - rejected",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p3", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p4", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p5", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy-new", Namespace: ns, CreationTimestamp: now},
				Spec: agenticv1alpha2.AccessPolicySpec{
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: gwapiv1.Group(agenticv0alpha0.GroupName),
							Kind:  "XBackend",
							Name:  "target-a",
						},
					}},
				},
			},
			wantAccepted: false,
		},
		{
			name: "over limit - seniority rules (current is older)",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: ns, CreationTimestamp: now}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: ns, CreationTimestamp: now}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p3", Namespace: ns, CreationTimestamp: now}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p4", Namespace: ns, CreationTimestamp: now}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p5", Namespace: ns, CreationTimestamp: now}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-a"}}}}},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy-old", Namespace: ns, CreationTimestamp: earlier},
				Spec: agenticv1alpha2.AccessPolicySpec{
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: gwapiv1.Group(agenticv0alpha0.GroupName),
							Kind:  "XBackend",
							Name:  "target-a",
						},
					}},
				},
			},
			wantAccepted: true,
		},
		{
			name: "multiple targets - one over limit fails all",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-full"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-full"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p3", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-full"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p4", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-full"}}}}},
				&agenticv1alpha2.XAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p5", Namespace: ns, CreationTimestamp: earlier}, Spec: agenticv1alpha2.AccessPolicySpec{TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.Group(agenticv0alpha0.GroupName), Kind: "XBackend", Name: "target-full"}}}}},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy-multi", Namespace: ns, CreationTimestamp: now},
				Spec: agenticv1alpha2.AccessPolicySpec{
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
								Group: gwapiv1.Group(agenticv0alpha0.GroupName),
								Kind:  "XBackend",
								Name:  "target-empty",
							},
						},
						{
							LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
								Group: gwapiv1.Group(agenticv0alpha0.GroupName),
								Kind:  "XBackend",
								Name:  "target-full",
							},
						},
					},
				},
			},
			wantAccepted: false,
		},
		{
			name: "determinism - name tie-breaker",
			existing: []runtime.Object{
				&agenticv1alpha2.XAccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "policy-b", Namespace: ns, CreationTimestamp: now},
					Spec: agenticv1alpha2.AccessPolicySpec{
						TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
							LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
								Group: gwapiv1.Group(agenticv0alpha0.GroupName),
								Kind:  "XBackend",
								Name:  "target-a",
							},
						}},
					},
				},
			},
			currentPolicy: &agenticv1alpha2.XAccessPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy-a", Namespace: ns, CreationTimestamp: now},
				Spec: agenticv1alpha2.AccessPolicySpec{
					TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
						LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
							Group: gwapiv1.Group(agenticv0alpha0.GroupName),
							Kind:  "XBackend",
							Name:  "target-a",
						},
					}},
				},
			},
			wantAccepted: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Include current policy in the list because lister.List() should find it
			allPolicies := make([]runtime.Object, 0, len(tt.existing)+1)
			allPolicies = append(allPolicies, tt.existing...)
			allPolicies = append(allPolicies, tt.currentPolicy)
			fakeClient := agenticclient.NewSimpleClientset(allPolicies...)
			informerFactory := agenticinformers.NewSharedInformerFactory(fakeClient, 0)
			lister := informerFactory.Agentic().V1alpha2().XAccessPolicies().Lister()

			for _, p := range allPolicies {
				_ = informerFactory.Agentic().V1alpha2().XAccessPolicies().Informer().GetIndexer().Add(p)
			}

			c := &Controller{
				agentic: agenticNetResources{
					client:             fakeClient,
					accessPolicyLister: lister,
				},
			}

			got := c.evaluateAccessPolicy(context.Background(), tt.currentPolicy)
			if got != tt.wantAccepted {
				t.Errorf("evaluateAccessPolicy() = %v, want %v", got, tt.wantAccepted)
			}

			// Verify status updates
			actions := fakeClient.Actions()
			// We expect an UpdateStatus for each targetRef
			expectedUpdates := len(tt.currentPolicy.Spec.TargetRefs)
			updateCount := 0
			for _, action := range actions {
				if action.GetVerb() == "update" && action.GetSubresource() == "status" {
					updateCount++
				}
			}

			if updateCount != expectedUpdates {
				t.Errorf("Expected %d status updates, got %d", expectedUpdates, updateCount)
			}
		})
	}
}

func TestEvaluateAccessPolicyRules(t *testing.T) {
	inline := func(methods ...gwapiv1.HTTPMethod) *agenticv1alpha2.AuthorizationRule {
		return &agenticv1alpha2.AuthorizationRule{Type: agenticv1alpha2.AuthorizationRuleTypeInline, Methods: methods}
	}
	policy := &agenticv1alpha2.XAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns"},
		Spec: agenticv1alpha2.AccessPolicySpec{
			TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "gw"},
			}},
			Rules: []agenticv1alpha2.AccessRule{{Name: "r", Authorization: inline()}},
		},
	}
	client := agenticclient.NewSimpleClientset(policy)
	factory := agenticinformers.NewSharedInformerFactory(client, 0)
	informer := factory.Agentic().V1alpha2().XAccessPolicies()
	if err := informer.Informer().GetIndexer().Add(policy); err != nil {
		t.Fatal(err)
	}
	c := &Controller{agentic: agenticNetResources{client: client, accessPolicyLister: informer.Lister()}}
	accepted := func() bool {
		got, err := client.AgenticV1alpha2().XAccessPolicies("ns").Get(context.Background(), "p", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return helpers.IsXAccessPolicyAccepted(got)
	}

	if c.evaluateAccessPolicy(context.Background(), policy) || accepted() {
		t.Fatal("invalid policy must be rejected")
	}

	policies := client.AgenticV1alpha2().XAccessPolicies("ns")
	fixed, err := policies.Get(context.Background(), "p", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fixed.Spec.Rules[0].Authorization = inline("GET")
	// Also move to another target: the old target's condition must not linger.
	fixed.Spec.TargetRefs[0].Name = "gw2"
	if fixed, err = policies.Update(context.Background(), fixed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if !c.evaluateAccessPolicy(context.Background(), fixed) || !accepted() {
		t.Fatal("fixed policy must be accepted again")
	}
}
