package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

// A failure in a later item must not be masked by the cancellation it triggers
// in an earlier, still in-flight item.
func TestConcurrentBatchReportsRootCause(t *testing.T) {
	slowStarted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/1.1.1.1") {
			close(slowStarted)
			<-r.Context().Done()
			return
		}
		<-slowStarted
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	c := shodan.NewClient("k", shodan.WithInternetDBURL(srv.URL))

	err := runInternetDBWithIO(context.Background(), c, []string{"1.1.1.1", "2.2.2.2"}, strings.NewReader(""), &bytes.Buffer{}, io.Discard, 0)

	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v, want the 401 root cause", err)
	}
}
