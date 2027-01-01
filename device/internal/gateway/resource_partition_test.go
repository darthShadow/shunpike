package gateway

import (
	"net/http"
	"testing"
)

// Each class of request target is in exactly the scope its resource names: a
// request in scope reaches upstream with the path and query it asked for, and
// every other one gets 404 and reaches none. A target is what follows the
// route's token.
func TestResourcePartition(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "") }}
	g := newGateway(t, up, nil)
	for _, row := range []struct {
		name    string
		res     Resource
		in, out []string
	}{
		{
			name: "path",
			res:  Resource{Path: "/files/42"},
			in:   []string{"/files/42", "/files/42?x=1", "/files/42?a;b=%zz"},
			out: []string{
				"/files", "/files/4", "/files/420", "/files/43", "/files/42/7", "/Files/42",
				"/files/42/", "//files/42", "/files/./42", "/x/../files/42",
				"/files%2F42", "/files/%34%32", "/files/%2e%2e/files/42", "/", "",
			},
		},
		{
			name: "root",
			res:  Resource{Path: "/"},
			in:   []string{"/", "/?x=1"},
			out:  []string{"", "/a", "//", "/.", "/..", "/./", "/%2e"},
		},
		{
			name: "child of the root",
			res:  Resource{Path: "/", Child: true},
			in:   []string{"/seg-1.ts", "/seg-1.ts?x=1"},
			out:  []string{"", "/", "//a", "/a/", "/a/b", "/.", "/..", "/a%2Fb"},
		},
		{
			name: "path with escapes",
			res:  Resource{Path: "/a b/é"},
			in:   []string{"/a%20b/%C3%A9"},
			out:  []string{"/a+b/%C3%A9", "/a%20b/e"},
		},
		{
			name: "child",
			res:  Resource{Path: "/hls/s1", Child: true},
			in:   []string{"/hls/s1/seg-1.ts", "/hls/s1/seg-1.ts?x=1"},
			out: []string{
				"/hls/s1", "/hls/s1/", "/hls/s1/a/b", "/hls/s1//a", "/hls/s1/a%2Fb",
				"/hls/s1/.", "/hls/s1/..", "/hls/s1/%2e%2e", "/hls/s10/a", "/hls/s1x",
			},
		},
		{
			name: "exact query",
			res:  Resource{Path: "/probe", Query: QueryExact, RawQuery: "size=1&k=a%20b"},
			in:   []string{"/probe?size=1&k=a%20b"},
			out: []string{
				"/probe", "/probe?size=1", "/probe?k=a%20b&size=1", "/probe?size=1&k=a+b",
				"/probe?size=1&k=a%20b&x=1",
			},
		},
		{
			name: "exact empty query",
			res:  Resource{Path: "/probe", Query: QueryExact},
			in:   []string{"/probe"},
			out:  []string{"/probe?x=1"},
		},
		{
			name: "identity query",
			res:  Resource{Path: "/sub", Query: QueryIdentity, RawQuery: "lang=en&n=2", Extra: []string{"position"}},
			in: []string{
				"/sub?lang=en&n=2", "/sub?n=2&lang=en", "/sub?l%61ng=en&n=2",
				"/sub?lang=en&n=2&position=4&position=5",
			},
			out: []string{
				"/sub", "/sub?lang=en", "/sub?lang=fr&n=2", "/sub?lang=en&lang=fr&n=2",
				"/sub?lang=en&n=2&token=x", "/sub?lang=en&n=2&x=%zz", "/sub?lang=en&n=2&position=4;x=1",
			},
		},
		{
			name: "identity without parameters",
			res:  Resource{Path: "/sub", Query: QueryIdentity, Extra: []string{"position"}},
			in:   []string{"/sub", "/sub?position=4"},
			out:  []string{"/sub?x=1"},
		},
		{
			name: "unknown query rule",
			res:  Resource{Path: "/files/42", Query: QueryIdentity + 1},
			out:  []string{"/files/42", "/files/42?x=1"},
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			urls, err := open(g, Spec{ID: row.name, Host: "files.test", Resources: []Resource{row.res}})
			if err != nil {
				t.Fatal(err)
			}
			prefix := "/d/" + tokenOf(t, urls[0])
			check := func(target string, status, sent int) {
				before := up.count()
				if code := raw(g, "GET", prefix+target).Code; code != status || up.count()-before != sent {
					t.Errorf("%q: status %d with %d upstream requests, want %d with %d", target, code, up.count()-before, status, sent)
				} else if sent == 1 {
					if got := up.calls[before].URL.RequestURI(); got != target {
						t.Errorf("%q: forwarded as %q", target, got)
					}
				}
			}
			for _, target := range row.in {
				check(target, http.StatusOK, 1)
			}
			for _, target := range row.out {
				check(target, http.StatusNotFound, 0)
			}
		})
	}
}

// Stage refuses a resource whose path is not canonical and rooted, or whose
// query does not parse where its rule reads it.
func TestStagedResourcePartition(t *testing.T) {
	g := newGateway(t, &upstream{}, nil)
	for _, row := range []struct {
		name string
		res  Resource
		ok   bool
	}{
		{"root", Resource{Path: "/"}, true},
		{"child of the root", Resource{Path: "/", Child: true}, true},
		{"deep path", Resource{Path: "/a/b/c"}, true},
		{"double root", Resource{Path: "//"}, false},
		{"path with a space", Resource{Path: "/a b"}, true},
		{"unread query that does not parse", Resource{Path: "/a", RawQuery: "%zz"}, true},
		{"exact query", Resource{Path: "/a", Query: QueryExact, RawQuery: "x=1"}, true},
		{"identity query", Resource{Path: "/a", Query: QueryIdentity, RawQuery: "x=1"}, true},
		{"empty path", Resource{}, false},
		{"relative path", Resource{Path: "a"}, false},
		{"dot segment", Resource{Path: "/a/."}, false},
		{"parent segment", Resource{Path: "/a/../b"}, false},
		{"double slash", Resource{Path: "/a//b"}, false},
		{"trailing slash", Resource{Path: "/a/"}, false},
		{"query in the path", Resource{Path: "/a?x=1"}, false},
		{"fragment in the path", Resource{Path: "/a#b"}, false},
		{"exact query with a bad escape", Resource{Path: "/a", Query: QueryExact, RawQuery: "%zz"}, false},
		{"identity query with a semicolon", Resource{Path: "/a", Query: QueryIdentity, RawQuery: "x=1;y=2"}, false},
	} {
		st, err := g.Stage(Spec{ID: row.name, Host: "files.test", Resources: []Resource{row.res}})
		if (err == nil) != row.ok {
			t.Errorf("%s: Stage(%+v) error = %v, want accepted: %t", row.name, row.res, err, row.ok)
		}
		g.Discard(st)
	}
	// One refused resource refuses its route.
	if _, err := g.Stage(Spec{ID: "mixed", Host: "files.test", Resources: []Resource{{Path: "/a"}, {Path: "b"}}}); err == nil {
		t.Error("Stage accepted a route with a relative second resource")
	}
}
