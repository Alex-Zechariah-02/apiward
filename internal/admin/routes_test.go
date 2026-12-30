// Every route of the Admin API refuses a request without a session, from another
// site and without its permission. The routes are read from the source, so a
// new one is tested as soon as it exists.

package admin

import (
	"context"
	"go/ast"
	"go/types"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// public returns the first arguments of the only direct registrations: the
// routes that need no session, and entry.pattern, which is route's own.
func public() []string {
	return []string{
		`"GET " + pipeline.JWKSPath`, `"GET /admin/health"`, `"GET /assets/{file}"`, `"GET /{$}"`,
		`"POST /admin/enrol"`, `"POST /admin/session"`, "entry.pattern",
	}
}

// personal returns the routes of an administrator's own session, which need
// no permission.
func personal() []string {
	return []string{"DELETE /admin/session", "GET /admin/session", "PUT /admin/password"}
}

// protected is a route behind route: its pattern and the name of its effect.
type protected struct{ pattern, effect string }

// registrations returns the sorted first arguments of every direct
// registration in the package, and every route value.
func registrations(t *testing.T) ([]string, []protected) {
	t.Helper()
	var direct []string
	var routes []protected
	add := func(value ast.Expr) {
		row, ok := value.(*ast.CompositeLit)
		if !ok || len(row.Elts) != 4 {
			t.Fatal("write each route as a value with its four fields")
		}
		pattern, ok := literal(row.Elts[0])
		if !ok {
			t.Fatalf("write the pattern %s as a string literal", types.ExprString(row.Elts[0]))
		}
		routes = append(routes, protected{pattern, types.ExprString(row.Elts[2])})
	}
	for _, file := range parsed(t, "admin") {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if name := called(n); name == "Handle" || name == "HandleFunc" {
					direct = append(direct, types.ExprString(n.Args[0]))
				}
			case *ast.CompositeLit:
				if list, ok := n.Type.(*ast.ArrayType); ok && types.ExprString(list.Elt) == "route" {
					for _, value := range n.Elts {
						add(value)
					}
				} else if name, ok := n.Type.(*ast.Ident); ok && name.Name == "route" {
					add(n)
				}
			}
			return true
		})
	}
	slices.Sort(direct)
	return direct, routes
}

// limited finds alice with the permissions it points to.
type limited struct {
	store.Reads
	permissions *store.Permission
}

func (l limited) Administrator(context.Context, string) (store.Administrator, bool, error) {
	return store.Administrator{Name: "alice", Status: store.AdminActive, Credential: 1, Permissions: *l.permissions}, true, nil
}

func TestEveryRouteIsProtected(t *testing.T) {
	t.Parallel()
	direct, routes := registrations(t)
	if want := public(); !slices.Equal(direct, want) {
		t.Errorf("routes registered without a session check: %q, want %q", direct, want)
	}
	c := openController(t)
	s := testServer(c)
	s.config.Profiling = true
	token, held, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	var permissions store.Permission
	s.store = limited{s.store, &permissions}
	api := s.Handler()
	gone, leave := context.WithCancel(t.Context())
	leave() // a stream that is not refused ends at once
	wildcard := regexp.MustCompile(`\{\w+\}`)
	var want []string
	for _, row := range routes {
		if row.pattern == "POST /test/publish" { // in fault-injection builds alone
			continue
		}
		method, path, _ := strings.Cut(row.pattern, " ")
		path = wildcard.ReplaceAllString(path, "1")
		refused := func(status int, reason string, holds store.Permission, spoil func(http.Header)) {
			t.Helper()
			permissions = holds
			r := httptest.NewRequestWithContext(gone, method, testOrigin+path, nil)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
			r.Header.Set("Origin", testOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set(csrfHeader, held.CSRF)
			spoil(r.Header)
			w := httptest.NewRecorder()
			api.ServeHTTP(w, r)
			if w.Code != status {
				t.Errorf("%s, spoiled for %s: %d, want %d", row.pattern, reason, w.Code, status)
			}
			if status == http.StatusForbidden {
				want = append(want, method+" "+path+" "+reason)
			}
		}
		change := unsafeMethod(method)
		refused(http.StatusUnauthorized, "no_session", store.PermAll, func(h http.Header) { h.Del("Cookie") })
		if change {
			refused(http.StatusForbidden, "bad_origin", store.PermAll, func(h http.Header) { h.Set("Origin", "http://127.0.0.1:2") })
			refused(http.StatusForbidden, "bad_origin", store.PermAll, func(h http.Header) { h.Del("Origin") })
			refused(http.StatusForbidden, "csrf", store.PermAll, func(h http.Header) { h.Del(csrfHeader) })
		} else {
			refused(http.StatusForbidden, "bad_origin", store.PermAll, func(h http.Header) { h.Set("Sec-Fetch-Site", "same-site") })
		}
		if slices.Contains(personal(), row.pattern) {
			continue
		}
		refused(http.StatusForbidden, "permission", 0, func(http.Header) {})
		if !change || row.effect == "asks" {
			continue
		}
		manages := store.PermManagePolicy
		if strings.HasPrefix(path, "/admin/blocked-") {
			manages = store.PermManageSubjects
		}
		refused(http.StatusForbidden, "permission", store.PermAll&^manages, func(http.Header) {})
	}
	_, records := logged(t, c, audit.AdminDenied)
	var got []string
	for _, e := range records {
		got = append(got, e.Method+" "+e.Path+" "+e.Reason)
	}
	if !slices.Equal(got, want) {
		t.Errorf("refusals recorded as %q\nwant %q", got, want)
	}
}
