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

import "testing"

func TestLocalReplyOnlyRewritesMCPDenials(t *testing.T) {
	filters := buildLocalReplyConfig().GetMappers()[0].GetFilter().GetAndFilter().GetFilters()
	for _, f := range filters {
		h := f.GetHeaderFilter().GetHeader()
		if h.GetName() == "mcp-method" && h.GetPresentMatch() {
			return
		}
	}
	t.Fatal("local reply rewrite must require the mcp-method header")
}
