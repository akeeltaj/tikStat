// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestModelHasNoPrometheusImports(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "snapshot.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse snapshot.go: %v", err)
	}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if strings.Contains(path, "prometheus") {
			t.Errorf("internal/model must not import prometheus, found %q", path)
		}
	}
}
