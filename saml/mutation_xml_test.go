package saml

import (
	"errors"
	"strings"
	"testing"
)

// The XML preflight bounds a document's roots, depth, nodes and character
// data, counting every element, attribute, text run, comment and processing
// instruction, and accepts each limit exactly.
func TestPreflightSAMLXMLBounds(t *testing.T) {
	element := func(children string) string { return "<r>" + children + "</r>" }
	text := strings.Repeat("x", maximumSAMLXMLTextBytes)
	attributes := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(` a`)
			b.WriteString(strings.Repeat("b", i/26))
			b.WriteByte(byte('a' + i%26))
			b.WriteString(`="1"`)
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		document string
		want     bool
	}{
		"text at the limit":            {element(text), true},
		"text past the limit":          {element(text + "x"), false},
		"text split past the limit":    {element(text[:len(text)/2] + "<x/>" + text[len(text)/2:] + "x"), false},
		"whitespace around the root":   {"\n<r/>\n", true},
		"text beside the root":         {"<r/>x", false},
		"no root":                      {"<!-- c -->", false},
		"two roots":                    {"<a/><b/>", false},
		"depth at the limit":           {strings.Repeat("<a>", maximumSAMLXMLDepth) + strings.Repeat("</a>", maximumSAMLXMLDepth), true},
		"depth past the limit":         {strings.Repeat("<a>", maximumSAMLXMLDepth+1) + strings.Repeat("</a>", maximumSAMLXMLDepth+1), false},
		"split text is one node":       {element("<x/>" + strings.Repeat("a<![CDATA[b]]>", maximumSAMLXMLNodes/2)), true},
		"nodes at the limit":           {element(strings.Repeat("<a/>", maximumSAMLXMLNodes-1)), true},
		"comments past the node limit": {element(strings.Repeat("<!--c-->", maximumSAMLXMLNodes)), false},
		"instructions past the limit":  {element(strings.Repeat("<?p d?>", maximumSAMLXMLNodes)), false},
		"attributes past the limit":    {"<r" + attributes(maximumSAMLXMLAttributes) + ">" + strings.Repeat("<a/>", maximumSAMLXMLNodes-maximumSAMLXMLAttributes) + "</r>", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := preflightSAMLXML(t.Context(), []byte(tc.document))
			if tc.want && err != nil || !tc.want && !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("preflight returned %v, want accepted %t", err, tc.want)
			}
		})
	}
}
