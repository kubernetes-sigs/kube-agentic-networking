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

package conformance

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/gateway-api/conformance/utils/kubernetes"
	confsuite "sigs.k8s.io/gateway-api/conformance/utils/suite"

	conftls "sigs.k8s.io/kube-agentic-networking/conformance/utils/tls"
)

const (
	// testerSPIFFEID is the identity of the conformance-tester Pod. The
	// SPIFFE and ServiceAccount matching tests expect this ID.
	testerSPIFFEID = "spiffe://cluster.local/ns/agentic-conformance-infra/sa/conformance-tester-sa"
	// testerCertSecretName is mounted into the conformance-tester Pod
	// (see resources/base.yaml.tmpl).
	testerCertSecretName = "conformance-tester-mtls"
)

// PrepareTLSResources creates a test CA in memory and, signed by it, the
// Gateway server certificate and the conformance-tester client certificate.
// It needs nothing from the implementation under test: no certificate
// signer, no PodCertificateRequest or ClusterTrustBundle feature gates.
//
// All three objects are created or updated on every run. make conformance
// keeps base resources between runs, and skipping objects that already exist
// would leave Secrets signed by an earlier run's CA next to this run's CA.
func PrepareTLSResources(t *testing.T, s *confsuite.ConformanceTestSuite, namespace string) {
	// The Gateway validates client certificates against this ConfigMap's ca.crt.
	caConfigMap, ca, caKey := kubernetes.MustCreateCACertConfigMap(t, namespace, "gateway-client-ca")
	require.NotNil(t, caConfigMap, "failed to create test CA")

	serverSecret := kubernetes.MustCreateCASignedCertSecret(t, namespace, "gateway-server-cert", []string{
		"conformance-primary",
		fmt.Sprintf("conformance-primary.%s", namespace),
		fmt.Sprintf("conformance-primary.%s.svc", namespace),
		fmt.Sprintf("conformance-primary.%s.svc.cluster.local", namespace),
	}, ca, caKey)

	testerSecret := conftls.MustCreateSPIFFEClientCertSecret(t, namespace, testerCertSecretName, testerSPIFFEID, []byte(caConfigMap.Data["ca.crt"]), ca, caKey)

	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: caConfigMap.Name}}
	// Copy only the CA certificate: the ConfigMap from MustCreateCACertConfigMap
	// also holds the CA private key, which the Gateway does not need.
	mustCreateOrUpdate(t, s, cm, func() {
		cm.Data = map[string]string{
			corev1.ServiceAccountRootCAKey: caConfigMap.Data[corev1.ServiceAccountRootCAKey],
		}
	})
	for _, want := range []*corev1.Secret{serverSecret, testerSecret} {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: want.Name}}
		mustCreateOrUpdate(t, s, secret, func() { secret.Type, secret.Data = want.Type, want.Data })
	}
}

// mustCreateOrUpdate creates obj, or updates it if it already exists, after
// mutate sets the wanted state. If the suite cleans up, obj is deleted when
// the test ends.
func mustCreateOrUpdate(t *testing.T, s *confsuite.ConformanceTestSuite, obj client.Object, mutate func()) {
	ctx, cancel := context.WithTimeout(context.Background(), s.TimeoutConfig.CreateTimeout)
	defer cancel()
	_, err := controllerutil.CreateOrUpdate(ctx, s.Client, obj, func() error { mutate(); return nil })
	require.NoErrorf(t, err, "error creating or updating %s/%s", obj.GetNamespace(), obj.GetName())

	if s.Cleanup {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), s.TimeoutConfig.DeleteTimeout)
			defer cancel()
			require.NoErrorf(t, client.IgnoreNotFound(s.Client.Delete(ctx, obj)), "error deleting %s/%s", obj.GetNamespace(), obj.GetName())
		})
	}
}
