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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/gateway-api/conformance/utils/kubernetes"
	confsuite "sigs.k8s.io/gateway-api/conformance/utils/suite"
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

	testerSecret := mustCreateSPIFFEClientCertSecret(t, namespace, testerCertSecretName, testerSPIFFEID, []byte(caConfigMap.Data["ca.crt"]), ca, caKey)

	s.Applier.MustApplyObjectsWithCleanup(t, s.Client, s.TimeoutConfig, []client.Object{caConfigMap, serverSecret, testerSecret}, s.Cleanup)
}

// mustCreateSPIFFEClientCertSecret returns a TLS Secret holding a client
// certificate whose URI SAN is spiffeID, signed by ca. The Secret also holds
// caPEM, the CA certificate, as ca.crt.
func mustCreateSPIFFEClientCertSecret(t *testing.T, namespace, name, spiffeID string, caPEM []byte, ca *x509.Certificate, caKey *rsa.PrivateKey) *corev1.Secret {
	id, err := url.Parse(spiffeID)
	require.NoError(t, err, "invalid SPIFFE ID")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, "failed to generate client key")

	now := time.Now()
	// A nil SerialNumber makes CreateCertificate pick a random one.
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		URIs:                  []*url.URL{id},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}, ca, &key.PublicKey, caKey)
	require.NoError(t, err, "failed to create client certificate")

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:              pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey:        pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
			corev1.ServiceAccountRootCAKey: caPEM,
		},
	}
}
