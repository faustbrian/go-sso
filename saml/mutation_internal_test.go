package saml

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

// The payload reader passes reads through while its context is live and
// refuses them once it is done.
func TestSPProtocolPayloadReaderHonorsItsContext(t *testing.T) {
	buffer := make([]byte, 8)
	n, err := spProtocolPayloadReader{ctx: t.Context(), reader: strings.NewReader("payload")}.Read(buffer)
	if err != nil || string(buffer[:n]) != "payload" {
		t.Fatalf("a live read returned %q, %v", buffer[:n], err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := (spProtocolPayloadReader{ctx: canceled, reader: strings.NewReader("payload")}).Read(buffer); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled read returned %d, %v", n, err)
	}
}

// The attribute guard resumes after a comment, CDATA section or processing
// instruction, wherever it sits, and still counts the attributes that follow.
// The deadline turns a guard that rescans an earlier offset into a failure
// instead of a hang.
func TestGuardSAMLXMLAttributesResumesAfterSkippedSections(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	root := `<root xmlns="urn:example" a="1" b="2" c="3" d="4" e="5" f="6">`
	for _, skipped := range []string{"<!--ab-->", "<!---->", "<!-- a longer comment than its prefix -->", "<![CDATA[x]]>", "<?pi x?>", "<??>", "<>"} {
		if err := guardSAMLXMLAttributes(ctx, []byte(root+skipped+`<a g="7"/></root>`)); err != nil {
			t.Fatalf("a document with %q was refused: %v", skipped, err)
		}
		crowded := `<a ` + strings.Repeat(`x="1" `, maximumSAMLXMLAttributesPerNode+1) + `/>`
		if err := guardSAMLXMLAttributes(ctx, []byte(root+skipped+crowded+`</root>`)); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("a crowded element after %q was not refused: %v", skipped, err)
		}
	}
}

// The guard reads each attribute name exactly: a namespace declaration with
// space before its equals sign or touching the tag's opening bracket still
// counts as a namespace, and a name that runs into an earlier value is
// refused.
func TestGuardSAMLXMLAttributesCountsNamesExactly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var spaced strings.Builder
	spaced.WriteString("<root")
	for i := range maximumSAMLXMLAttributesPerNode + 1 {
		fmt.Fprintf(&spaced, ` xmlns:p%d ='urn:example'`, i)
	}
	spaced.WriteString("/>")
	if err := guardSAMLXMLAttributes(ctx, []byte(spaced.String())); err != nil {
		t.Fatal("spaced namespace declarations were counted as attributes", err)
	}
	touching := "<root>" + strings.Repeat(`<xmlns='urn:example'/>`, maximumSAMLXMLNamespaces+1) + "</root>"
	if err := guardSAMLXMLAttributes(ctx, []byte(touching)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("namespace declarations touching the bracket escaped the namespace limit", err)
	}
	for _, document := range []string{`<a x="1"y="2"/>`, `<a x='1'y='2'/>`, `<a x=y=2/>`} {
		if err := guardSAMLXMLAttributes(ctx, []byte(document)); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s was not refused: %v", document, err)
		}
	}
}

// An empty document needs no scan, so the guard returns nil without
// consulting even a cancelled context.
func TestGuardSAMLXMLAttributesEmptyDocument(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := guardSAMLXMLAttributes(canceled, nil); err != nil {
		t.Fatal("an empty document was scanned", err)
	}
}

// positiveSPDERInteger returns the unsigned magnitude of a canonical,
// positive, primitive universal INTEGER, and nil for every other shape.
func TestPositiveSPDERIntegerShapes(t *testing.T) {
	for name, tc := range map[string]struct {
		der, magnitude, rest []byte
	}{
		"small":               {der: []byte{0x02, 0x01, 0x05, 0xff}, magnitude: []byte{0x05}, rest: []byte{0xff}},
		"high bit padded":     {der: []byte{0x02, 0x02, 0x00, 0x80}, magnitude: []byte{0x80}, rest: []byte{}},
		"truncated":           {der: []byte{0x02, 0x05, 0x01}},
		"context class":       {der: []byte{0x80, 0x01, 0x05}},
		"application class":   {der: []byte{0x42, 0x01, 0x05}},
		"octet string":        {der: []byte{0x04, 0x01, 0x05}},
		"constructed integer": {der: []byte{0x22, 0x03, 0x02, 0x01, 0x05}},
		"empty":               {der: []byte{0x02, 0x00}},
		"negative":            {der: []byte{0x02, 0x01, 0x80}},
		"zero":                {der: []byte{0x02, 0x01, 0x00}},
		"non-minimal":         {der: []byte{0x02, 0x02, 0x00, 0x05}},
	} {
		t.Run(name, func(t *testing.T) {
			magnitude, rest := positiveSPDERInteger(tc.der)
			if !bytes.Equal(magnitude, tc.magnitude) || (magnitude == nil) != (tc.magnitude == nil) || !bytes.Equal(rest, tc.rest) {
				t.Fatalf("got %x, %x; want %x, %x", magnitude, rest, tc.magnitude, tc.rest)
			}
		})
	}
}

// derTLV encodes one DER element with a minimal definite length.
func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	switch n := len(content); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// derUnsigned encodes a positive INTEGER from its magnitude.
func derUnsigned(magnitude []byte) []byte {
	if magnitude[0]&0x80 != 0 {
		magnitude = append([]byte{0}, magnitude...)
	}
	return derTLV(0x02, magnitude)
}

// rsaShape builds the PKCS#8 envelope around a two-prime PKCS#1 shape, with
// hooks to break each layer. It is a preflight control, not a usable key.
type rsaShape struct {
	envelopeVersion, keyVersion byte
	oid                         []byte
	sequenceTag                 byte
	modulus, exponent           []byte
	operands                    [6][]byte
	keyTrailer, envelopeTrailer []byte
}

func validRSAShape(modulusBytes int) rsaShape {
	modulus := make([]byte, modulusBytes)
	modulus[0], modulus[modulusBytes-1] = 0x80, 0x01
	return rsaShape{
		oid:         []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01},
		sequenceTag: 0x30,
		modulus:     modulus,
		exponent:    []byte{0x01, 0x00, 0x01},
		operands:    [6][]byte{{1}, {1}, {1}, {1}, {1}, {1}},
	}
}

func (s rsaShape) der() []byte {
	body := derTLV(0x02, []byte{s.keyVersion})
	body = append(body, derUnsigned(s.modulus)...)
	body = append(body, derUnsigned(s.exponent)...)
	for _, operand := range s.operands {
		body = append(body, derUnsigned(operand)...)
	}
	key := append(derTLV(s.sequenceTag, body), s.keyTrailer...)
	algorithm := derTLV(0x30, append(derTLV(0x06, s.oid), 0x05, 0x00))
	envelope := derTLV(0x02, []byte{s.envelopeVersion})
	envelope = append(envelope, algorithm...)
	envelope = append(envelope, derTLV(0x04, key)...)
	return append(derTLV(0x30, envelope), s.envelopeTrailer...)
}

// The RSA preflight admits the canonical two-prime shape at each bound and
// refuses each fault on its own.
func TestBoundedSPRSAPrivateKeyRefusesEachFaultAlone(t *testing.T) {
	odd := func(n int, top byte) []byte {
		m := make([]byte, n)
		m[0], m[n-1] = top, 0x01
		return m
	}
	for name, tc := range map[string]struct {
		change func(*rsaShape)
		want   bool
	}{
		"2048-bit modulus":        {func(*rsaShape) {}, true},
		"4096-bit modulus":        {func(s *rsaShape) { s.modulus = odd(512, 0x80) }, true},
		"four-byte exponent":      {func(s *rsaShape) { s.exponent = []byte{0x01, 0x00, 0x00, 0x01} }, true},
		"exponent three":          {func(s *rsaShape) { s.exponent = []byte{3} }, true},
		"one-byte high exponent":  {func(s *rsaShape) { s.exponent = []byte{0x83} }, true},
		"envelope trailer":        {func(s *rsaShape) { s.envelopeTrailer = []byte{0} }, false},
		"envelope version":        {func(s *rsaShape) { s.envelopeVersion = 1 }, false},
		"algorithm":               {func(s *rsaShape) { s.oid = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01} }, false},
		"key trailer":             {func(s *rsaShape) { s.keyTrailer = []byte{0} }, false},
		"key context class":       {func(s *rsaShape) { s.sequenceTag = 0xb0 }, false},
		"key set":                 {func(s *rsaShape) { s.sequenceTag = 0x31 }, false},
		"key primitive":           {func(s *rsaShape) { s.sequenceTag = 0x10 }, false},
		"key version":             {func(s *rsaShape) { s.keyVersion = 1 }, false},
		"513-byte modulus":        {func(s *rsaShape) { s.modulus = odd(513, 0x80) }, false},
		"even modulus":            {func(s *rsaShape) { s.modulus[len(s.modulus)-1] = 0x02 }, false},
		"2040-bit modulus":        {func(s *rsaShape) { s.modulus = odd(255, 0x80) }, false},
		"five-byte exponent":      {func(s *rsaShape) { s.exponent = []byte{0x01, 0x00, 0x00, 0x00, 0x01} }, false},
		"four-byte high exponent": {func(s *rsaShape) { s.exponent = []byte{0x80, 0x00, 0x00, 0x01} }, false},
		"even exponent":           {func(s *rsaShape) { s.exponent = []byte{4} }, false},
		"exponent one":            {func(s *rsaShape) { s.exponent = []byte{1} }, false},
		"operand longer than n":   {func(s *rsaShape) { s.operands[0] = odd(257, 0x01) }, false},
		"operand equal to n":      {func(s *rsaShape) { s.operands[5] = s.modulus }, false},
	} {
		t.Run(name, func(t *testing.T) {
			shape := validRSAShape(256)
			tc.change(&shape)
			if got := boundedSPRSAPrivateKey(shape.der()); got != tc.want {
				t.Fatalf("preflight %t, want %t", got, tc.want)
			}
		})
	}
}

// The bundle layout accepts each length from 1 up to its limit and refuses
// zero, the limit plus one and any total that the lengths do not fill
// exactly, each fault on its own. Lengths near the uint32 maximum cannot wrap
// the sum.
func TestSPSigningCredentialLayoutBounds(t *testing.T) {
	const keyLimit, certificateLimit = 10, 20
	total := func(key, certificate uint32) int { return spSigningCredentialHeaderBytes + int(key) + int(certificate) }
	for name, tc := range map[string]struct {
		total            int
		key, certificate uint32
		want             bool
	}{
		"smallest":                {total(1, 1), 1, 1, true},
		"below both limits":       {total(keyLimit-1, certificateLimit-1), keyLimit - 1, certificateLimit - 1, true},
		"at both limits":          {total(keyLimit, certificateLimit), keyLimit, certificateLimit, true},
		"zero key":                {total(0, 1), 0, 1, false},
		"key past its limit":      {total(keyLimit+1, 1), keyLimit + 1, 1, false},
		"zero certificate":        {total(1, 0), 1, 0, false},
		"certificate past limit":  {total(1, certificateLimit+1), 1, certificateLimit + 1, false},
		"total one short":         {total(1, 1) - 1, 1, 1, false},
		"total one long":          {total(1, 1) + 1, 1, 1, false},
		"key that wraps a 32-bit": {total(1, 1), math.MaxUint32, 1, false},
		"certificate that wraps":  {total(1, 1), 1, math.MaxUint32, false},
	} {
		if got := spSigningCredentialLayout(tc.total, tc.key, tc.certificate, keyLimit, certificateLimit); got != tc.want {
			t.Errorf("%s: layout %t, want %t", name, got, tc.want)
		}
	}
	// Under limits that admit them, a key of 2^32-16 bytes and a certificate
	// of header+1 bytes sum, in 32 bits, to exactly header+1: the int64 sum
	// still refuses them.
	if spSigningCredentialLayout(spSigningCredentialHeaderBytes+1, math.MaxUint32-spSigningCredentialHeaderBytes+1, spSigningCredentialHeaderBytes+1, math.MaxInt, math.MaxInt) {
		t.Error("lengths that wrap a 32-bit sum to the total were accepted")
	}
}
