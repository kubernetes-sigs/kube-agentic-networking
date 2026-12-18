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

package tls

import (
	cryptotls "crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/gateway-api/conformance/utils/kubernetes"
)

func TestSPIFFEClientCertSecret(t *testing.T) {
	const spiffeID = "spiffe://cluster.local/ns/agentic-conformance-infra/sa/conformance-tester-sa"

	caConfigMap, ca, caKey := kubernetes.MustCreateCACertConfigMap(t, "ns", "ca")
	secret := MustCreateSPIFFEClientCertSecret(t, "ns", "tester", spiffeID, []byte(caConfigMap.Data["ca.crt"]), ca, caKey)

	pair, err := cryptotls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	require.NoError(t, err, "certificate and key must match")
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(secret.Data[corev1.ServiceAccountRootCAKey]), "ca.crt must hold the CA")
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	require.NoError(t, err, "certificate must chain to the CA as a client certificate")

	require.Len(t, cert.URIs, 1)
	require.Equal(t, spiffeID, cert.URIs[0].String())

	// Clusters are reused between runs (make conformance keeps base
	// resources), so the certificate must outlive a single run by far.
	require.Greater(t, time.Until(cert.NotAfter), 364*24*time.Hour, "certificate must be valid for a year")
}
