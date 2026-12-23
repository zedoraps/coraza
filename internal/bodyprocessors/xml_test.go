// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"slices"
	gostrings "strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/strings"
)

func TestXMLAttribures(t *testing.T) {
	xmldoc := `<?xml version="1.0" encoding="UTF-8"?>
<bookstore>
<book>
  <title lang="en">Harry <bold>Potter</bold> Biography</title>
  <price secret="value">29.99</price>
</book>

<book>
  <title lang="en">Learning XML</title>
  <price>39.95</price>
</book>

</bookstore>`
	attrs, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
	if err != nil {
		t.Error(err)
	}
	if len(attrs) != 3 {
		t.Errorf("Expected 3 attributes, got %d", len(attrs))
	}
	if len(contents) != 6 {
		t.Errorf("Expected 6 contents, got %d", len(contents))
	}
	eattrs := []string{"en", "value"}
	econtent := []string{"Harry", "Potter", "Biography", "29.99", "Learning XML", "39.95"}
	for _, attr := range eattrs {
		if !strings.InSlice(attr, attrs) {
			t.Errorf("Expected attribute %s, got %v", attr, attrs)
		}
	}
	for _, content := range econtent {
		if !strings.InSlice(content, contents) {
			t.Errorf("Expected content %s, got %v", content, contents)
		}
	}
}

func TestXMLPayloadFlexibility(t *testing.T) {
	xmldoc := `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<body>Don't forget me this weekend!
		</note>`
	_, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
	if err != nil {
		t.Error(err)
	}
	for _, content := range []string{"Tove", "Jani", "Reminder", "Don't forget me this weekend!"} {
		if !strings.InSlice(content, contents) {
			t.Errorf("Expected content %s, got %v", content, contents)
		}
	}
	if len(contents) != 4 {
		t.Errorf("Expected 4 contents, got %d", len(contents))
	}
}

func TestXMLUnexpectedEOF(t *testing.T) {
	testCases := []struct {
		Name  string
		Input string
		Want  []string
	}{
		{
			Name: "inTheMiddleOfText",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<body>Don't forget`,
			Want: []string{"Tove", "Jani", "Reminder", "Don't forget"},
		},
		{
			Name: "inTheMiddleOfStartElement",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<bod`,
			Want: []string{"Tove", "Jani", "Reminder"},
		},
		{
			Name: "inTheMiddleOfEndElement",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading`,
			Want: []string{"Tove", "Jani", "Reminder"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			xmldoc := tc.Input
			_, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
			if err != nil {
				t.Error(err)
			}
			if got, want := len(contents), len(tc.Want); got != want {
				t.Errorf("contents count mismatch, got=%d, want=%d", got, want)
			}
			for i := range min(len(contents), len(tc.Want)) {
				if got, want := contents[i], tc.Want[i]; got != want {
					t.Errorf("Expected content got=%s, want=%s", got, want)
				}
			}
		})
	}
}

// Elements named like the void elements of HTML are ordinary elements in XML. The
// malformed rows pin what is read of a body that only a lenient parser accepts.
func TestXMLVoidElementNames(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		cutByLimit  bool
		wantAttrs   []string
		wantContent []string
		wantErr     bool
	}{
		{name: "text and attribute", body: `<r><param a="1">x</param>y</r>`, wantAttrs: []string{"1"}, wantContent: []string{"x", "y"}},
		{name: "root element", body: `<link>x</link>`, wantContent: []string{"x"}},
		{name: "nested", body: `<r><meta><param><param>x</param>y</param><n>z</n></meta></r>`, wantContent: []string{"x", "y", "z"}},
		{name: "end tag without content", body: `<r><br></br>x</r>`, wantContent: []string{"x"}},
		{name: "end tag after white space", body: "<r><br>\n</br>x</r>", wantContent: []string{"x"}},
		{name: "upper case", body: `<r><BR>x</BR></r>`, wantContent: []string{"x"}},
		{name: "namespace prefix", body: `<a:link xmlns:a="u">x</a:link>`, wantAttrs: []string{"u"}, wantContent: []string{"x"}},
		{name: "text cut by a comment is joined", body: `<param>un<!---->ion</param>`, wantContent: []string{"un", "ion", "union"}},
		{name: "attribute white space is normalized", body: "<param a='x\ty'>z</param>", wantAttrs: []string{"x\ty", "x y"}, wantContent: []string{"z"}},
		{name: "root cut by the body limit", body: `<param>x`, cutByLimit: true, wantContent: []string{"x"}},
		{name: "cut by the body limit later on", body: `<r><param>x</param><b`, cutByLimit: true, wantContent: []string{"x"}},
		{name: "as deep as the limit", body: `<link><link><link><link>x</link></link></link></link>`, wantContent: []string{"x"}},

		{name: "deeper than the limit", body: `<link><link><link><link><link>x</link></link></link></link></link>`, wantErr: true},
		{name: "left open, the text around it is joined", body: `<r>un<br>ion</r>`, wantContent: []string{"un", "ion", "union"}},
		{name: "left open many times is not nesting", body: `<r><br><br><br><br><br>x</r>`, wantContent: []string{"x"}},
		{name: "left open next to a closed one", body: `<r>un<br>ion<param>x</param></r>`, wantErr: true},
		{name: "closed in another case", body: `<r><BR>x</br></r>`, wantErr: true},
		{name: "closed without its prefix", body: `<r><a:link>x</link></r>`, wantErr: true},
		{name: "ended early by the client", body: `<r><param>x</param>`, wantErr: true},
		{name: "undeclared entity reference", body: `<param>&nbsp;</param>`, wantErr: true},
		{name: "second root element", body: `<param>x</param><r/>`, wantErr: true},
		{name: "repeated attribute", body: `<param a="1" a="2">x</param>`, wantErr: true},
		{name: "repeated attribute with a prefix", body: `<param b:a="1" b:a="2">x</param>`, wantErr: true},
		{name: "repeated attribute through two prefixes", body: `<param xmlns:b="u" xmlns:c="u" b:a="1" c:a="2">x</param>`, wantErr: true},
		{name: "same local name in two namespaces", body: `<param xmlns:b="u" xmlns:c="v" b:a="1" c:a="2" a="3">x</param>`, wantAttrs: []string{"u", "v", "1", "2", "3"}, wantContent: []string{"x"}},
		{name: "XML declaration after a byte order mark", body: "\ufeff<?xml version=\"1.0\"?><!DOCTYPE param><param>x</param>", wantContent: []string{"\ufeff", "x"}},
		{name: "XML declaration after the root", body: `<param>x</param><?xml version="1.0"?>`, wantErr: true},
		{name: "second DOCTYPE", body: `<!DOCTYPE param><!DOCTYPE param><param>x</param>`, wantErr: true},
		{name: "DOCTYPE inside the root", body: `<param><!DOCTYPE param>x</param>`, wantErr: true},
		{name: "element hidden in a declaration", body: `<!x <a>hidden</a>><param>x</param>`, wantErr: true},
		{name: "double hyphen in a comment", body: `<param><!-- a -- b -->x</param>`, wantErr: true},
		{name: "'<' in an attribute value", body: `<param a="<">x</param>`, wantErr: true},
		// Not well-formed either, but every value is there for the rules.
		{name: "no space between attributes", body: `<param a="1"b="2">x</param>`, wantAttrs: []string{"1", "2"}, wantContent: []string{"x"}},
		{name: "undeclared prefix", body: `<param b:a="1">x</param>`, wantAttrs: []string{"1"}, wantContent: []string{"x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, content, truncated, err := readXMLCut(gostrings.NewReader(tt.body), 4, 0, tt.cutByLimit)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error: got %v, want an error: %v", err, tt.wantErr)
			}
			if truncated {
				t.Error("truncated without a value limit")
			}
			if !slices.Equal(attrs, tt.wantAttrs) {
				t.Errorf("attribute values: got %q, want %q", attrs, tt.wantAttrs)
			}
			if !slices.Equal(content, tt.wantContent) {
				t.Errorf("text values: got %q, want %q", content, tt.wantContent)
			}
		})
	}
}

// Not a profile: the claim is about memory growth, which no profile assertion sees.
// Text cut into many pieces must cost memory linear in its size: doubling the
// pieces must not quadruple the bytes allocated.
func TestXMLManyTextPiecesAllocLinear(t *testing.T) {
	allocated := func(n int) uint64 {
		body := "<a>" + gostrings.Repeat("x<!---->", n) + "</a>"
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, _, err := readXML(gostrings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(4000), allocated(8000)
	if large > 3*small {
		t.Errorf("bytes allocated grow faster than the input: %d for 4000 pieces, %d for 8000", small, large)
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// Not a profile: the rows compare the kept values in order and the bytes read
// from the body, which no profile assertion sees.
func TestXMLValueLimit(t *testing.T) {
	var manyAttrs gostrings.Builder
	for i := range 50000 {
		fmt.Fprintf(&manyAttrs, " a%d='2'", i)
	}
	tests := []struct {
		name          string
		body          string
		limit         int
		wantAttrs     []string
		wantContent   []string
		wantTruncated bool
		// maxRead, when set, is the most bytes of the body that may be read.
		maxRead int
	}{
		{
			name:          "text values over the limit are dropped",
			body:          `<r><a>1</a><a>2</a><a>3</a><a>4</a></r>`,
			limit:         3,
			wantContent:   []string{"1", "2", "3"},
			wantTruncated: true,
		},
		{
			name:        "a body with exactly the limit is kept whole",
			body:        `<r><a>1</a><a>2</a><a>3</a></r>`,
			limit:       3,
			wantContent: []string{"1", "2", "3"},
		},
		{
			name:          "attribute values and text values share one count",
			body:          `<r a="1"><b c="2">3</b><d>4</d></r>`,
			limit:         3,
			wantAttrs:     []string{"1", "2"},
			wantContent:   []string{"3"},
			wantTruncated: true,
		},
		{
			name:        "a limit of zero keeps every value",
			body:        `<r a="1"><b c="2">3</b><d>4</d></r>`,
			limit:       0,
			wantAttrs:   []string{"1", "2"},
			wantContent: []string{"3", "4"},
		},
		{
			name:          "the joined form of a text cut by a comment counts as a value",
			body:          `<r>a<!---->b</r>`,
			limit:         2,
			wantContent:   []string{"a", "b"},
			wantTruncated: true,
		},
		{
			name:          "the normalized form of an attribute value counts as a value",
			body:          "<r a=\"x\ty\"/>",
			limit:         1,
			wantAttrs:     []string{"x\ty"},
			wantTruncated: true,
		},
		{
			name:          "one tag with more attributes than the limit",
			body:          `<r a b="2" c=3 d='4' e/>`,
			limit:         3,
			wantAttrs:     []string{"a", "2", "3"},
			wantTruncated: true,
		},
		{
			name:      "one tag with exactly the limit",
			body:      `<r a b="2" c=3/>`,
			limit:     3,
			wantAttrs: []string{"a", "2", "3"},
		},
		{
			name:      "names, spaces and '>' inside a quoted value are not attributes",
			body:      `<r a="b c > d=e f" g = 'h "i" j'/>`,
			limit:     2,
			wantAttrs: []string{"b c > d=e f", `h "i" j`},
		},
		{
			name:        "a tag written inside a comment or a CDATA section is not counted",
			body:        `<r><!-- <x a b c d e f> --><![CDATA[<x a b c d e f>]]></r>`,
			limit:       2,
			wantContent: []string{"<x a b c d e f>"},
		},
		{
			name:          "text in elements named like HTML void elements counts",
			body:          `<r>` + gostrings.Repeat("<param>1</param>", 50000) + `</r>`,
			limit:         3,
			wantContent:   []string{"1", "1", "1"},
			wantTruncated: true,
			maxRead:       8192,
		},
		{
			name:          "a tag of many attributes after such an element is not read to its end",
			body:          "<r><param>1</param><b" + manyAttrs.String() + "/></r>",
			limit:         3,
			wantAttrs:     []string{"2", "2"},
			wantContent:   []string{"1"},
			wantTruncated: true,
			maxRead:       8192,
		},
		{
			name:          "a tag of many attributes is not read to its end",
			body:          "<r" + gostrings.Repeat(" a", 200000) + "/>",
			limit:         3,
			wantAttrs:     []string{"a", "a", "a"},
			wantTruncated: true,
			maxRead:       8192,
		},
		{
			name:          "a body of many small elements is not read to its end",
			body:          "<r>" + gostrings.Repeat("<a>1</a>", 50000) + "</r>",
			limit:         3,
			wantContent:   []string{"1", "1", "1"},
			wantTruncated: true,
			maxRead:       8192,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &countingReader{r: gostrings.NewReader(tt.body)}
			attrs, content, truncated, err := readXMLCut(body, 0, tt.limit, false)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(attrs, tt.wantAttrs) {
				t.Errorf("attribute values: got %q, want %q", attrs, tt.wantAttrs)
			}
			if !slices.Equal(content, tt.wantContent) {
				t.Errorf("text values: got %q, want %q", content, tt.wantContent)
			}
			if truncated != tt.wantTruncated {
				t.Errorf("truncated: got %v, want %v", truncated, tt.wantTruncated)
			}
			if tt.maxRead > 0 && body.n > tt.maxRead {
				t.Errorf("read %d bytes of %d, want at most %d", body.n, len(tt.body), tt.maxRead)
			}
		})
	}
}
