// Package inner holds a redacted leaf for the redactguard fixture.
package inner

import (
	"errors"
	"fmt"
)

// ErrSensitiveSerialization is this package's refusal.
var ErrSensitiveSerialization = errors.New("refused")

// Secret is a redacted leaf.
type Secret struct{ Value string }

func (Secret) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("inner.Secret(redacted)")) }
func (Secret) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (Secret) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Receipt carries a leaf and is allowlisted by the tests.
type Receipt struct{ Leaf Secret }

// Key keeps its material behind a pointer, so fmt prints only an address.
type Key struct{ state *[32]byte }

func (Key) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("inner.Key(redacted)")) }
