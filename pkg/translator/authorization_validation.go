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
	"errors"
	"fmt"
	"regexp"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	agenticv1alpha2 "sigs.k8s.io/kube-agentic-networking/api/v1alpha2"
)

// ValidateRule reports whether a rule can be translated without widening
// access. It is the fail-closed gate for objects the CRD validation did not
// catch (for example objects stored before a validation rule existed).
func ValidateRule(rule agenticv1alpha2.AccessRule) error {
	if rule.Source == nil && rule.Authorization == nil {
		return errors.New("rule must specify at least one of source or authorization")
	}
	if err := ValidateSource(rule.Source); err != nil {
		return err
	}
	return ValidateAuthorization(rule.Authorization)
}

// ValidateSource rejects a source whose type does not match the field that is
// set. A nil source is valid and means "any source".
func ValidateSource(src *agenticv1alpha2.AccessRuleSource) error {
	if src == nil {
		return nil
	}
	switch src.Type {
	case agenticv1alpha2.AuthorizationSourceTypeSPIFFE:
		if src.SPIFFE == nil || *src.SPIFFE == "" {
			return errors.New("spiffe must be specified when source type is 'SPIFFE'")
		}
		if src.ServiceAccount != nil {
			return errors.New("serviceAccount must not be specified when source type is 'SPIFFE'")
		}
	case agenticv1alpha2.AuthorizationSourceTypeServiceAccount:
		if src.ServiceAccount == nil || src.ServiceAccount.Name == "" {
			return errors.New("serviceAccount must be specified when source type is 'ServiceAccount'")
		}
		if src.SPIFFE != nil {
			return errors.New("spiffe must not be specified when source type is 'ServiceAccount'")
		}
	default:
		return fmt.Errorf("unsupported source type %q", src.Type)
	}
	return nil
}

// ValidateAuthorization reports whether an authorization block can be translated
// without widening access. A nil block is valid and means "allow everything from the
// rule's source". A non-nil block must be an Inline rule with at least one matcher
// (all of them translatable) or a CEL rule with a CEL expression.
func ValidateAuthorization(auth *agenticv1alpha2.AuthorizationRule) error {
	if auth == nil {
		return nil
	}
	hasMatcher := len(auth.Methods) > 0 || len(auth.Paths) > 0 || len(auth.Headers) > 0 ||
		len(auth.Hosts) > 0 || len(auth.Ports) > 0
	switch auth.Type {
	case agenticv1alpha2.AuthorizationRuleTypeInline:
		if auth.CEL != nil {
			return errors.New("cel must not be specified when type is set to 'Inline'")
		}
		if !hasMatcher {
			return errors.New("Inline authorization must specify at least one matcher (methods, paths, headers, hosts, or ports)")
		}
		if err := validateInlineMatchers(auth); err != nil {
			return err
		}
		for _, p := range auth.Paths {
			if p.Type == nil {
				continue
			}
			switch *p.Type {
			case gatewayv1.PathMatchExact, gatewayv1.PathMatchPathPrefix, gatewayv1.PathMatchRegularExpression:
			default:
				return fmt.Errorf("unsupported path match type %q", *p.Type)
			}
		}
		for _, h := range auth.Headers {
			if h.Type == nil {
				continue
			}
			switch *h.Type {
			case gatewayv1.HeaderMatchExact, gatewayv1.HeaderMatchRegularExpression:
			default:
				return fmt.Errorf("unsupported header match type %q", *h.Type)
			}
		}
	case agenticv1alpha2.AuthorizationRuleTypeCEL:
		if auth.CEL == nil {
			return errors.New("cel must be specified when type is set to 'CEL'")
		}
		if auth.CEL.Expression == "" {
			return errors.New("cel.expression must not be empty")
		}
		if hasMatcher {
			return errors.New("methods, paths, headers, hosts and ports must not be specified when type is set to 'CEL'")
		}
	default:
		return fmt.Errorf("unsupported authorization type %q", auth.Type)
	}
	return nil
}

// validateInlineMatchers rejects matchers that Envoy would NACK or that would
// silently match more than intended.
func validateInlineMatchers(auth *agenticv1alpha2.AuthorizationRule) error {
	for _, p := range auth.Paths {
		if p.Value == nil || *p.Value == "" {
			return errors.New("path match value must not be empty")
		}
		if p.Type != nil && *p.Type == gatewayv1.PathMatchRegularExpression {
			if _, err := regexp.Compile(*p.Value); err != nil {
				return fmt.Errorf("invalid path regular expression %q: %w", *p.Value, err)
			}
		}
	}
	for _, h := range auth.Headers {
		if h.Type != nil && *h.Type == gatewayv1.HeaderMatchRegularExpression {
			if _, err := regexp.Compile(h.Value); err != nil {
				return fmt.Errorf("invalid header regular expression %q: %w", h.Value, err)
			}
		}
	}
	for _, port := range auth.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("port %d must be between 1 and 65535", port)
		}
	}
	return nil
}
