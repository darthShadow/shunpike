package gateway

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// QueryRule says which request queries a resource accepts.
type QueryRule int

// The query rules.
const (
	// QueryAny accepts every query.
	QueryAny QueryRule = iota
	// QueryExact accepts only the resource's RawQuery, byte for byte.
	QueryExact
	// QueryIdentity accepts a query that carries every parameter of the
	// resource's RawQuery with its value, and no other parameter than those in
	// Extra.
	QueryIdentity
)

// Resource is one request path a route serves.
type Resource struct {
	Path     string // path at the host, from its root
	RawQuery string
	Child    bool // match exactly one more path segment under Path instead of Path
	Query    QueryRule
	Extra    []string
	OneShot  bool // one GET; the route's token is revoked when it ends
	// Headers are sent upstream on this resource's requests. A name here wins over
	// the same name in the route's Headers. The player's own header of any of these
	// names never reaches upstream.
	Headers http.Header
}

// match reports whether a request path and raw query are in the resource's scope.
func (r Resource) match(path, rawQuery string) bool {
	if r.Child {
		// The root is the only canonical path that ends in a slash.
		rest, ok := strings.CutPrefix(path, strings.TrimSuffix(r.Path, "/")+"/")
		if !ok || rest == "" || strings.Contains(rest, "/") {
			return false
		}
	} else if path != r.Path {
		return false
	}
	switch r.Query {
	case QueryAny:
		return true
	case QueryExact:
		return rawQuery == r.RawQuery
	case QueryIdentity:
		return r.identity(rawQuery)
	}
	return false
}

func (r Resource) identity(rawQuery string) bool {
	want, err := url.ParseQuery(r.RawQuery)
	if err != nil {
		return false
	}
	got, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			return false
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && !slices.Contains(r.Extra, k) {
			return false
		}
	}
	return true
}
