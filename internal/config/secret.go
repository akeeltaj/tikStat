// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"strings"
)

const redactedValue = "[REDACTED]"

// Secret wraps sensitive credential material so it is redacted when formatted
// or marshaled as text. Call Raw only at transport boundaries that need the
// underlying credential value.
type Secret string

// String always returns "[REDACTED]".
func (s Secret) String() string {
	return redactedValue
}

// GoString always returns "[REDACTED]".
func (s Secret) GoString() string {
	return redactedValue
}

// MarshalText always returns "[REDACTED]".
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(redactedValue), nil
}

// Raw returns the underlying secret value.
func (s Secret) Raw() string {
	return string(s)
}

type usernameSource struct {
	literal *string
	envVar  *string
	file    *string
}

func (u usernameSource) count() int {
	n := 0
	if u.literal != nil {
		n++
	}
	if u.envVar != nil {
		n++
	}
	if u.file != nil {
		n++
	}
	return n
}

func (u usernameSource) isSet() bool {
	return u.count() > 0
}

func (u usernameSource) validate(scope string) error {
	if u.count() > 1 {
		return fmt.Errorf("%s: specify at most one of username, username_env, or username_file", scope)
	}
	return nil
}

func (u usernameSource) resolve(scope string) (Secret, error) {
	switch {
	case u.literal != nil:
		if *u.literal == "" {
			return "", fmt.Errorf("%s: username must not be empty", scope)
		}
		return Secret(*u.literal), nil
	case u.envVar != nil:
		return resolveEnvSecret(scope, "username_env", *u.envVar)
	case u.file != nil:
		return resolveFileSecret(scope, "username_file", *u.file)
	default:
		return "", fmt.Errorf("%s: missing username (configure username, username_env, or username_file)", scope)
	}
}

type passwordSource struct {
	envVar *string
	file   *string
}

func (p passwordSource) count() int {
	n := 0
	if p.envVar != nil {
		n++
	}
	if p.file != nil {
		n++
	}
	return n
}

func (p passwordSource) isSet() bool {
	return p.count() > 0
}

func (p passwordSource) validate(scope string) error {
	if p.count() > 1 {
		return fmt.Errorf("%s: specify at most one of password_env or password_file", scope)
	}
	return nil
}

func (p passwordSource) resolve(scope string) (Secret, error) {
	switch {
	case p.envVar != nil:
		return resolveEnvSecret(scope, "password_env", *p.envVar)
	case p.file != nil:
		return resolveFileSecret(scope, "password_file", *p.file)
	default:
		return "", fmt.Errorf("%s: missing password (configure password_env or password_file)", scope)
	}
}

func resolveEnvSecret(scope, field, envName string) (Secret, error) {
	if envName == "" {
		return "", fmt.Errorf("%s: %s must not be empty", scope, field)
	}
	val, ok := os.LookupEnv(envName)
	if !ok {
		return "", fmt.Errorf("%s: %s %q is not set", scope, field, envName)
	}
	if val == "" {
		return "", fmt.Errorf("%s: %s %q is empty", scope, field, envName)
	}
	return Secret(val), nil
}

func resolveFileSecret(scope, field, path string) (Secret, error) {
	if path == "" {
		return "", fmt.Errorf("%s: %s must not be empty", scope, field)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: reading %s %q: %w", scope, field, path, err)
	}
	// Trim trailing CR/LF for Kubernetes Secret mount compatibility.
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", fmt.Errorf("%s: %s %q is empty", scope, field, path)
	}
	return Secret(val), nil
}
