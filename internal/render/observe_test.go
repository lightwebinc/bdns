package render

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An observe answer is held to its bounds while it is decoded: at most
// MaxObservePaths urls, each with at most maxObserveHeaders headers.
func TestObserveBounds(t *testing.T) {
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	o := NewObserver(&Config{Members: MembersConfig{Checker: srv.URL}})
	site := strings.Repeat("ab", 32)
	head := `{"site":"` + site + `","name":"www.example.com","state":"t","manifest":"","urls":`
	url := func(headers int) string {
		var h []string
		for i := range headers {
			h = append(h, fmt.Sprintf(`"x-h%d":"v"`, i))
		}
		return `{"path":"/","status":200,"etag":"","location":"","headers":{` + strings.Join(h, ",") + `}}`
	}
	list := func(n, headers int) string {
		var u []string
		for range n {
			u = append(u, url(headers))
		}
		return head + "[" + strings.Join(u, ",") + "]}"
	}
	for _, c := range []struct {
		body string
		ok   bool
	}{
		{list(2, 3), true},
		{list(MaxObservePaths, maxObserveHeaders), true},
		{list(MaxObservePaths+1, 1), false},
		{list(1, maxObserveHeaders+1), false},
		{head + "null}", true},
		{head + `{"a":1}}`, false},
	} {
		answer = c.body
		a, err := o.Observe(context.Background(), site, "www.example.com", nil)
		if (err == nil) != c.ok {
			t.Fatalf("%.80s...: %v", c.body[len(head):], err)
		}
		if err == nil && len(a.URLs) > 0 && len(a.URLs[0].Headers) == 0 {
			t.Fatal("headers lost")
		}
	}
}
