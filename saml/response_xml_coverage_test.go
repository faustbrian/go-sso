package saml

import (
	"context"
	"strings"
	"testing"
)

// The bounded parser refuses a document with no element and an unterminated
// comment, and stops on a caller cancelled while a long tag is scanned.
func TestSAMLXMLParserBoundaries(t *testing.T) {
	assertSAMLXMLDenied(t, []byte("<!--only a comment-->"), ErrInvalidInput)
	assertSAMLXMLDenied(t, []byte("<r><!-- never closed"), ErrInvalidInput)
	long := []byte(`<r a="` + strings.Repeat("v", 5000) + `"/>`)
	assertSAMLXMLAccepted(t, long)
	assertSAMLXMLDenied(t, long, context.Canceled, &cancelsAfter{Context: context.Background(), n: 2})
}
