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

// Package tls creates the certificates the conformance runner hands to the
// Gateway and the conformance-tester Pod.
package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MustCreateSPIFFEClientCertSecret returns a TLS Secret holding a client
// certificate whose URI SAN is spiffeID, signed by ca. The Secret also holds
// caPEM, the CA certificate, as ca.crt. The certificate is valid for a year,
// like the ones from gateway-api's MustCreateCASignedCertSecret.
func MustCreateSPIFFEClientCertSecret(t *testing.T, namespace, name, spiffeID string, caPEM []byte, ca *x509.Certificate, caKey *rsa.PrivateKey) *corev1.Secret {
	id, err := url.Parse(spiffeID)
	require.NoError(t, err, "invalid SPIFFE ID")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, "failed to generate client key")

	now := time.Now()
	// A nil SerialNumber makes CreateCertificate pick a random one.
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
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
