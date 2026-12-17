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
	"fmt"
	"reflect"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"

	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	agenticv0alpha0 "sigs.k8s.io/kube-agentic-networking/api/v0alpha0"
	agenticv1alpha2 "sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
	agenticinformersv1alpha2 "sigs.k8s.io/kube-agentic-networking/k8s/client/informers/externalversions/api/v1alpha2"
	"sigs.k8s.io/kube-agentic-networking/pkg/constants"
	helpersv1alpha2 "sigs.k8s.io/kube-agentic-networking/pkg/helpers"
	"sigs.k8s.io/kube-agentic-networking/pkg/translator"
)

// AccessPolicyTargetRefIndex is the index name for looking up AccessPolicies by target ref (namespace/name of XBackend).
const AccessPolicyTargetRefIndex = "targetRef"

// accessPolicyTargetRefIndexFunc indexes AccessPolicies by each XBackend targetRef (namespace/name).
// Used by the informer cache to support O(1) lookup of policies targeting a given backend.
func accessPolicyTargetRefIndexFunc(obj interface{}) ([]string, error) {
	policy, ok := obj.(*agenticv1alpha2.XAccessPolicy)
	if !ok {
		return nil, nil
	}
	var keys []string
	for _, targetRef := range policy.Spec.TargetRefs {
		if !isXBackendTargetRef(targetRef) {
			continue
		}
		keys = append(keys, policy.Namespace+"/"+string(targetRef.Name))
	}
	return keys, nil
}

func (c *Controller) setupAccessPolicyEventHandlers(accessPolicyInformer agenticinformersv1alpha2.XAccessPolicyInformer) error {
	_, err := accessPolicyInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    c.onAccessPolicyAdd,
		UpdateFunc: c.onAccessPolicyUpdate,
		DeleteFunc: c.onAccessPolicyDelete,
	})
	return err
}

func (c *Controller) onAccessPolicyAdd(obj interface{}) {
	policy := obj.(*agenticv1alpha2.XAccessPolicy)
	klog.V(4).InfoS("Adding AccessPolicy", "accesspolicy", klog.KObj(policy))

	if c.evaluateAccessPolicy(context.Background(), policy) {
		c.enqueueGatewaysForAccessPolicy(policy)
	}
}

func (c *Controller) onAccessPolicyUpdate(old, newObj interface{}) {
	oldPolicy := old.(*agenticv1alpha2.XAccessPolicy)
	newPolicy := newObj.(*agenticv1alpha2.XAccessPolicy)

	if hasAccessPolicyChanged(oldPolicy, newPolicy) {
		klog.V(4).InfoS("Updating AccessPolicy", "accesspolicy", klog.KObj(oldPolicy))

		// Always re-evaluate, so a fixed policy becomes accepted again.
		c.evaluateAccessPolicy(context.Background(), newPolicy)

		// If the policy was enforced before, its Gateways must be rebuilt even
		// when it is now rejected or no longer targets them.
		if helpersv1alpha2.IsXAccessPolicyAccepted(oldPolicy) {
			c.enqueueGatewaysForAccessPolicy(oldPolicy)
		}
		c.enqueueGatewaysForAccessPolicy(newPolicy)
	}
}

func (c *Controller) onAccessPolicyDelete(obj interface{}) {
	policy, ok := obj.(*agenticv1alpha2.XAccessPolicy)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			runtime.HandleError(fmt.Errorf("couldn't get object from tombstone %#v", obj))
			return
		}
		policy, ok = tombstone.Obj.(*agenticv1alpha2.XAccessPolicy)
		if !ok {
			runtime.HandleError(fmt.Errorf("tombstone contained object that is not a AccessPolicy %#v", obj))
			return
		}
	}
	klog.V(4).InfoS("Deleting AccessPolicy", "accesspolicy", klog.KObj(policy))

	// TODO: When a policy is deleted, we should re-enqueue all other AccessPolicies
	// that were targeting the same resources. This allows a previously rejected
	// policy to be accepted if a "senior" policy has been removed.
	c.enqueueGatewaysForAccessPolicy(policy)
}

// enqueueGatewaysForAccessPolicy enqueues all Gateways that are affected by the given AccessPolicy.
// It also enqueues the targeted XBackend for finalizer reconciliation.
// When an AccessPolicy targets a Gateway, that Gateway is enqueued so its finalizer can be re-evaluated on AccessPolicy delete (avoids deadlock).
func (c *Controller) enqueueGatewaysForAccessPolicy(policy *agenticv1alpha2.XAccessPolicy) {
	isAccepted := helpersv1alpha2.IsXAccessPolicyAccepted(policy)
	isDeleting := policy.DeletionTimestamp != nil
	shouldEnqueueGW := isAccepted || isDeleting

	for _, targetRef := range policy.Spec.TargetRefs {
		if isGatewayTargetRef(targetRef) {
			// Always enqueue targeted Gateways so syncGateway can add/maintain the Gateway finalizer
			// and re-evaluate hasAccessPoliciesTargetingGateway when this policy changes or is removed.
			// This matches the "wake parent on dependent delete" pattern from
			// https://github.com/kubernetes-sigs/kube-agentic-networking/pull/148 (see also #150).
			// Unlike XBackend→Gateway fan-out, we do not gate on policy acceptance: rejected policies
			// still block Gateway deletion via hasAccessPoliciesTargetingGateway until removed.
			gatewayKey := policy.Namespace + "/" + string(targetRef.Name)
			c.gatewayqueue.Add(gatewayKey)
			continue
		}

		if isXBackendTargetRef(targetRef) {
			backend, err := c.agentic.backendLister.XBackends(policy.Namespace).Get(string(targetRef.Name))
			if err != nil {
				if apierrors.IsNotFound(err) {
					// TODO: Set status condition on AccessPolicy to indicate missing backend
					klog.InfoS("AccessPolicy targets a non-existent Backend", "accesspolicy", klog.KObj(policy), "backend", types.NamespacedName{Namespace: policy.Namespace, Name: string(targetRef.Name)})
				} else {
					runtime.HandleError(fmt.Errorf("failed to get backend %s/%s targeted by access policy %s: %w", policy.Namespace, targetRef.Name, policy.Name, err))
				}
				continue
			}

			// Always enqueue backend for finalizer reconciliation.
			// This ensures that if a policy (even a rejected one) is deleted,
			// the targeted backend can re-evaluate its finalizer.
			c.enqueueBackendForFinalizer(backend)

			// We only reconcile Gateways/Envoy for accepted policies.
			if shouldEnqueueGW {
				c.enqueueGatewaysForBackend(backend)
			}
			continue
		}

		klog.InfoS("AccessPolicy targets an unsupported resource", "accesspolicy", klog.KObj(policy), "targetRef", targetRef)
	}
}

func isXBackendTargetRef(targetRef gwapiv1.LocalPolicyTargetReferenceWithSectionName) bool {
	return targetRef.Group == agenticv0alpha0.GroupName && targetRef.Kind == "XBackend"
}

func isGatewayTargetRef(targetRef gwapiv1.LocalPolicyTargetReferenceWithSectionName) bool {
	return targetRef.Group == gwapiv1.GroupName && targetRef.Kind == "Gateway"
}

func hasAccessPolicyChanged(oldPolicy, newPolicy *agenticv1alpha2.XAccessPolicy) bool {
	specChanged := newPolicy.Generation != oldPolicy.Generation || !reflect.DeepEqual(newPolicy.Annotations, oldPolicy.Annotations)
	deletionTimestampChanged := newPolicy.DeletionTimestamp != oldPolicy.DeletionTimestamp
	acceptanceChanged := helpersv1alpha2.IsXAccessPolicyAccepted(newPolicy) != helpersv1alpha2.IsXAccessPolicyAccepted(oldPolicy)

	return specChanged || deletionTimestampChanged || acceptanceChanged
}

// isMoreSenior returns true if p1 is "more senior" (established earlier) than p2.
// Seniority is determined by CreationTimestamp, with Name as a deterministic tie-breaker.
func isMoreSenior(p1, p2 *agenticv1alpha2.XAccessPolicy) bool {
	if !p1.CreationTimestamp.Equal(&p2.CreationTimestamp) {
		return p1.CreationTimestamp.Before(&p2.CreationTimestamp)
	}
	return p1.Name < p2.Name
}

// evaluateAccessPolicy checks target limits and rule validity together and
// writes the final Accepted status once for all targets.
// It returns true if the policy is accepted.
func (c *Controller) evaluateAccessPolicy(ctx context.Context, policy *agenticv1alpha2.XAccessPolicy) bool {
	reason, message, err := c.checkTargetLimits(policy)
	if err != nil {
		runtime.HandleError(err)
		return false
	}
	if reason == agenticv1alpha2.PolicyReasonAccepted {
		reason, message = checkRules(policy)
	}
	accepted := reason == agenticv1alpha2.PolicyReasonAccepted

	for _, targetRef := range policy.Spec.TargetRefs {
		if err := c.updateAccessPolicyStatus(ctx, policy, targetRef, accepted, reason, message); err != nil {
			runtime.HandleError(fmt.Errorf("failed to update AccessPolicy status: %w", err))
		}
	}

	return accepted
}

// checkTargetLimits reports whether the policy is within the per-target limits.
func (c *Controller) checkTargetLimits(policy *agenticv1alpha2.XAccessPolicy) (gwapiv1.PolicyConditionReason, string, error) {
	// TODO: Index AccessPolicies by their target refs for more efficient lookups.
	// https://github.com/kubernetes-sigs/kube-agentic-networking/issues/168
	allPolicies, err := c.agentic.accessPolicyLister.XAccessPolicies(policy.Namespace).List(labels.Everything())
	if err != nil {
		return "", "", fmt.Errorf("failed to list AccessPolicies: %w", err)
	}

	// 1. Group all policies by their target resource.
	targetToPolicies := make(map[string][]*agenticv1alpha2.XAccessPolicy)
	for _, p := range allPolicies {
		for _, ref := range p.Spec.TargetRefs {
			id := getTargetID(ref)
			targetToPolicies[id] = append(targetToPolicies[id], p)
		}
	}

	// 2. Evaluate each target of the current policy.
	shouldAccept := true
	var failureMessage string

	for _, targetRef := range policy.Spec.TargetRefs {
		id := getTargetID(targetRef)
		policies := targetToPolicies[id]

		if c.seniorPoliciesAtLimit(policy, policies) {
			shouldAccept = false
			failureMessage = fmt.Sprintf("Maximum number of AccessPolicies (%d) exceeded for target %s", constants.MaxAccessPoliciesPerTarget, targetRef.Name)
			klog.InfoS("Rejecting AccessPolicy: exceeded limit for target", "accesspolicy", klog.KObj(policy), "target", targetRef.Name, "limit", constants.MaxAccessPoliciesPerTarget)
			break
		}

		if policy.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth {
			hasSeniorExtAuth := false
			for _, p := range policies {
				if p.Name == policy.Name {
					continue
				}
				if p.Spec.Action == agenticv1alpha2.ActionTypeExternalAuth && isMoreSenior(p, policy) {
					hasSeniorExtAuth = true
					break
				}
			}
			if hasSeniorExtAuth {
				shouldAccept = false
				failureMessage = fmt.Sprintf("An older ExternalAuth AccessPolicy already exists for target %s", targetRef.Name)
				klog.InfoS("Rejecting AccessPolicy: conflicted ExternalAuth action for target", "accesspolicy", klog.KObj(policy), "target", targetRef.Name)
				break
			}
		}
	}

	if !shouldAccept {
		return agenticv1alpha2.PolicyReasonLimitPerTargetExceeded, failureMessage, nil
	}
	return agenticv1alpha2.PolicyReasonAccepted, "AccessPolicy accepted for target", nil
}

// seniorPoliciesAtLimit returns true if the number of policies with higher seniority
// targeting the same resource has already reached the configured maximum limit.
func (c *Controller) seniorPoliciesAtLimit(policy *agenticv1alpha2.XAccessPolicy, allPoliciesForTarget []*agenticv1alpha2.XAccessPolicy) bool {
	if len(allPoliciesForTarget) <= constants.MaxAccessPoliciesPerTarget {
		return false
	}

	// To avoid sorting on every reconciliation event, we simply count how many
	// policies for this target have higher seniority than the current one.
	seniorCount := 0
	for _, p := range allPoliciesForTarget {
		if p.Name == policy.Name {
			continue
		}
		if isMoreSenior(p, policy) {
			seniorCount++
		}
	}

	// If there are already 'max' policies more senior than us, we are over the limit.
	return seniorCount >= constants.MaxAccessPoliciesPerTarget
}

func getTargetID(ref gwapiv1.LocalPolicyTargetReferenceWithSectionName) string {
	return fmt.Sprintf("%s/%s/%s", ref.Group, ref.Kind, ref.Name)
}

func (c *Controller) updateAccessPolicyStatus(ctx context.Context, policy *agenticv1alpha2.XAccessPolicy, targetRef gwapiv1.LocalPolicyTargetReferenceWithSectionName, accepted bool, reason gwapiv1.PolicyConditionReason, message string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh, err := c.agentic.client.AgenticV1alpha2().XAccessPolicies(policy.Namespace).Get(ctx, policy.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		policyCopy := fresh.DeepCopy()

		// Drop our conditions for targets the policy no longer references, so a
		// stale Accepted=False cannot keep the policy rejected.
		policyCopy.Status.Ancestors = slices.DeleteFunc(policyCopy.Status.Ancestors, func(a gwapiv1.PolicyAncestorStatus) bool {
			if a.ControllerName != gwapiv1.GatewayController(constants.ControllerName) {
				return false
			}
			return !slices.ContainsFunc(fresh.Spec.TargetRefs, func(ref gwapiv1.LocalPolicyTargetReferenceWithSectionName) bool {
				return ref.Name == a.AncestorRef.Name && ref.Group == ptr.Deref(a.AncestorRef.Group, "") && ref.Kind == ptr.Deref(a.AncestorRef.Kind, "")
			})
		})

		status := metav1.ConditionTrue
		if !accepted {
			status = metav1.ConditionFalse
		}

		newCondition := metav1.Condition{
			Type:               string(agenticv1alpha2.PolicyConditionAccepted),
			Status:             status,
			Reason:             string(reason),
			Message:            message,
			ObservedGeneration: fresh.Generation,
		}

		parentRef := gwapiv1.ParentReference{
			Group:     ptr.To(targetRef.Group),
			Kind:      ptr.To(targetRef.Kind),
			Namespace: ptr.To(gwapiv1.Namespace(policy.Namespace)),
			Name:      targetRef.Name,
		}

		var ancestorStatus *gwapiv1.PolicyAncestorStatus
		for i := range policyCopy.Status.Ancestors {
			if reflect.DeepEqual(policyCopy.Status.Ancestors[i].AncestorRef, parentRef) {
				ancestorStatus = &policyCopy.Status.Ancestors[i]
				break
			}
		}

		if ancestorStatus == nil {
			policyCopy.Status.Ancestors = append(policyCopy.Status.Ancestors, gwapiv1.PolicyAncestorStatus{
				AncestorRef:    parentRef,
				ControllerName: gwapiv1.GatewayController(constants.ControllerName),
			})
			ancestorStatus = &policyCopy.Status.Ancestors[len(policyCopy.Status.Ancestors)-1]
		}

		meta.SetStatusCondition(&ancestorStatus.Conditions, newCondition)

		if reflect.DeepEqual(fresh.Status, policyCopy.Status) {
			return nil
		}

		_, err = c.agentic.client.AgenticV1alpha2().XAccessPolicies(policy.Namespace).UpdateStatus(ctx, policyCopy, metav1.UpdateOptions{})
		return err
	})
}

// checkRules validates that every rule is translatable without widening access
// (see translator.ValidateRule) and that all CEL expressions compile.
func checkRules(policy *agenticv1alpha2.XAccessPolicy) (gwapiv1.PolicyConditionReason, string) {
	for _, rule := range policy.Spec.Rules {
		if err := translator.ValidateRule(rule); err != nil {
			return gwapiv1.PolicyReasonInvalid, fmt.Sprintf("rule %q: %v", rule.Name, err)
		}
		if rule.Authorization != nil && rule.Authorization.Type == agenticv1alpha2.AuthorizationRuleTypeCEL && rule.Authorization.CEL != nil {
			if _, err := translator.CompileCelExpression(rule.Authorization.CEL.Expression); err != nil {
				return agenticv1alpha2.PolicyReasonInvalidCEL, fmt.Sprintf("Failed to compile CEL expression %q: %v", rule.Authorization.CEL.Expression, err)
			}
		}
	}
	return agenticv1alpha2.PolicyReasonAccepted, "AccessPolicy accepted for target"
}
