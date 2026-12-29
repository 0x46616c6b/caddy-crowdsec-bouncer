package appsec

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/httputils"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/testutils"
)

func TestChallengeRelay(t *testing.T) {
	const submit = "/crowdsec-internal/challenge/submit"
	const normalizedAsset = "/a/../crowdsec-internal//challenge/pow-worker.js?asset=1"
	const normalizedSubmit = "/a/../crowdsec-internal//challenge/submit?proof=1"
	const asset = "/crowdsec-internal/challenge/pow-worker.js"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "192.0.2.1", r.Header.Get("X-Crowdsec-Appsec-Ip"))
		uri := r.Header.Get("X-Crowdsec-Appsec-Uri")
		assert.Equal(t, r.Header.Get("X-Test-Original-URI"), uri)
		switch uri {
		case submit, normalizedSubmit:
			assert.Equal(t, "20", r.Header.Get("X-Crowdsec-Appsec-Http-Version"))
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, int64(len("proof")), r.ContentLength)
			assert.Equal(t, "proof", string(body))
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"challenge","user_body_content":"ok","user_cookies":["__crowdsec_challenge=opaque; Path=/; HttpOnly","other=b"]}`)
		case normalizedAsset:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"challenge","user_body_content":"worker()"}`)
		case asset, normalizedAsset + "&allow":
			w.WriteHeader(http.StatusOK)
		case asset + "?allow":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"allow"}`)
		case asset + "?log":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"log"}`)
		case asset + "?unavailable", "/ordinary":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			t.Errorf("unexpected URI at AppSec: %q", uri)
		}
	}))
	t.Cleanup(s.Close)

	h := Handler{
		logger: zaptest.NewLogger(t),
		crowdsec: testutils.NewCrowdSecModule(t, t.Context(), fmt.Sprintf(
			`{"api_key":"test","appsec_url":%q,"appsec_fail_open":true,"appsec_max_body_bytes":5}`, s.URL)),
	}
	origin := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		assert.Equal(t, "/ordinary", r.URL.Path)
		_, err := io.WriteString(w, "origin")
		return err
	})
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, 2, r.ProtoMajor)
		if r.Method == http.MethodPost {
			assert.Equal(t, int64(-1), r.ContentLength)
		}
		ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{})
		caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
		assert.NoError(t, h.ServeHTTP(w, r.WithContext(ctx), origin))
		if r.URL.Path != "/ordinary" {
			want := "ban"
			if r.RequestURI == submit || r.RequestURI == normalizedSubmit || r.RequestURI == normalizedAsset {
				want = "challenge"
			}
			assert.Equal(t, want, caddyhttp.GetVar(ctx, httputils.RemediationVarKey))
		}
	}))
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(front.Close)

	request := func(method, path, body string) (*http.Response, string) {
		t.Helper()
		var stream io.ReadCloser
		if body != "" {
			// Hide the reader's length so HTTP/2 omits Content-Length.
			stream = io.NopCloser(strings.NewReader(body))
		}
		req, err := http.NewRequestWithContext(t.Context(), method, front.URL+path, stream)
		require.NoError(t, err)
		req.Header.Set("X-Crowdsec-Appsec-Http-Version", "11")
		req.Header.Set("X-Test-Original-URI", path)
		resp, err := front.Client().Do(req)
		require.NoError(t, err)
		defer func() { assert.NoError(t, resp.Body.Close()) }()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, string(data)
	}

	for _, uri := range []string{submit, normalizedSubmit} {
		result, body := request(http.MethodPost, uri, "proof")
		assert.Equal(t, http.StatusOK, result.StatusCode)
		assert.Equal(t, "ok", body)
		assert.Equal(t, []string{"__crowdsec_challenge=opaque; Path=/; HttpOnly; Secure", "other=b; Secure"}, result.Header.Values("Set-Cookie"))
	}

	oversized, _ := request(http.MethodPost, submit+"?large", "proof-extra")
	assert.Equal(t, http.StatusRequestEntityTooLarge, oversized.StatusCode)
	assert.Empty(t, oversized.Header.Values("Set-Cookie"))

	resp, js := request(http.MethodGet, normalizedAsset, "")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "worker()", js)

	for _, path := range []string{asset, normalizedAsset + "&allow", asset + "?allow", asset + "?log", asset + "?unavailable"} {
		resp, _ := request(http.MethodGet, path, "")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, path)
	}
	_, body := request(http.MethodGet, "/ordinary", "")
	assert.Equal(t, "origin", body)
}
