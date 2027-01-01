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

package tests

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/gateway-api/conformance/utils/kubernetes"
	"sigs.k8s.io/gateway-api/conformance/utils/suite"
	"sigs.k8s.io/gateway-api/pkg/features"

	"sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
	localfeatures "sigs.k8s.io/kube-agentic-networking/conformance/utils/features"
	"sigs.k8s.io/kube-agentic-networking/pkg/helpers"
)

var XAccessPolicyHTTPMatching = suite.ConformanceTest{
	ShortName:   "XAccessPolicyHTTPMatching",
	Description: "Verifies that path, method and header matchers in one rule are ANDed.",
	Features:    []features.FeatureName{localfeatures.SupportAccessPolicyGateway, features.SupportGateway},
	Manifests:   []string{"tests/xaccesspolicy-http-matching.yaml"},
	Test: func(t *testing.T, s *suite.ConformanceTestSuite) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		namespace := "agentic-conformance-infra"
		policyName := types.NamespacedName{Name: "xaccesspolicy-http-matching", Namespace: namespace}
		pod := getTesterPodName(t, namespace)

		policy := &v1alpha2.XAccessPolicy{}
		err := wait.PollUntilContextCancel(ctx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
			if err := s.Client.Get(ctx, policyName, policy); err != nil {
				return false, client.IgnoreNotFound(err)
			}
			return helpers.IsXAccessPolicyAccepted(policy), nil
		})
		require.NoError(t, err, "timed out waiting for XAccessPolicy to be accepted")

		gatewayName := types.NamespacedName{Name: "conformance-primary", Namespace: namespace}
		addr, err := kubernetes.WaitForGatewayAddress(t, s.Client, s.TimeoutConfig, kubernetes.NewGatewayRef(gatewayName))
		require.NoError(t, err, "failed to get gateway IP")

		tool := "X-Test-Tool: get-sum"
		version := "MCP-Protocol-Version: 2026-07-28"
		both := []string{tool, version}
		check := func(method, path string, headers []string, want int) {
			assertHTTPStatus(t, addr, namespace, pod, method, path, headers, want)
		}

		check("GET", "/echo/allowed", both, 200)
		check("GET", "/echo/other", both, 403)
		check("POST", "/echo/allowed", both, 403)
		check("GET", "/echo/allowed", []string{tool}, 403)
		check("GET", "/echo/allowed", []string{version}, 403)
		check("GET", "/echo/allowed", []string{"X-Test-Tool: echo", version}, 403)
	},
}

func init() {
	ConformanceTests = append(ConformanceTests, XAccessPolicyHTTPMatching)
}
