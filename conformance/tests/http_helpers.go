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
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/wait"
)

// assertHTTPStatus sends a request from the tester pod and retries until the
// gateway returns the wanted status, allowing time for xDS to propagate.
func assertHTTPStatus(t *testing.T, gatewayAddr, namespace, podName, method, path string, headers []string, want int) {
	t.Helper()

	host, _, err := net.SplitHostPort(gatewayAddr)
	if err != nil {
		host = gatewayAddr
	}

	args := []string{
		"exec", podName, "-n", namespace, "--",
		"curl", "-ks", "-o", "/dev/null", "-w", "%{http_code}",
		"--cert", agentCertPath, "--key", agentKeyPath, "--cacert", agentCAPath,
		"-X", method,
	}
	for _, h := range headers {
		args = append(args, "-H", h)
	}
	args = append(args, "https://"+net.JoinHostPort(host, "443")+path)

	var out string
	err = wait.PollUntilContextTimeout(t.Context(), interval, time.Minute, true, func(ctx context.Context) (bool, error) {
		out, err = runKubectlOutput(ctx, t, args...)
		if err != nil || out != strconv.Itoa(want) {
			t.Logf("%s %s: got %q (err: %v), want %d, will retry", method, path, out, err, want)
			//nolint:nilerr // Retry transient HTTP request failures until timeout.
			return false, nil
		}
		return true, nil
	})
	require.NoError(t, err, "%s %s never returned %d", method, path, want)
}
