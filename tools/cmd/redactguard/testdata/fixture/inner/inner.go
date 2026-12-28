// Package inner holds a redacted leaf for the redactguard fixture.
package inner

import "fmt"

// Secret is a redacted leaf.
type Secret struct{ Value string }

func (Secret) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("inner.Secret(redacted)")) }
func (Secret) MarshalJSON() ([]byte, error) { return nil, fmt.Errorf("refused") }
func (Secret) MarshalText() ([]byte, error) { return nil, fmt.Errorf("refused") }

// Receipt carries a leaf and is allowlisted by the tests.
type Receipt struct{ Leaf Secret }
