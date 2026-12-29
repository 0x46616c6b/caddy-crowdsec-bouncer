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
			_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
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

	request := func(method, path, body, wantRemediation string) *httptest.ResponseRecorder {
		t.Helper()
		ctx := context.WithValue(t.Context(), caddyhttp.VarsCtxKey, map[string]any{})
		caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
		r := httptest.NewRequestWithContext(ctx, method, "https://example.com"+path, http.NoBody)
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
		if body != "" {
			r.Body = io.NopCloser(strings.NewReader(body))
			r.ContentLength = -1
		}
		r.Header.Set("X-Crowdsec-Appsec-Http-Version", "11")
		r.Header.Set("X-Test-Original-URI", path)
		w := httptest.NewRecorder()
		require.NoError(t, h.ServeHTTP(w, r, origin))
		if wantRemediation != "" {
			assert.Equal(t, wantRemediation, caddyhttp.GetVar(ctx, httputils.RemediationVarKey), path)
		}
		return w
	}

	for _, uri := range []string{submit, normalizedSubmit} {
		result := request(http.MethodPost, uri, "proof", "challenge")
		assert.Equal(t, http.StatusOK, result.Code)
		assert.Equal(t, "ok", result.Body.String())
		assert.Equal(t, []string{"__crowdsec_challenge=opaque; Path=/; HttpOnly; Secure", "other=b; Secure"}, result.Result().Header.Values("Set-Cookie"))
	}

	oversized := request(http.MethodPost, submit+"?large", "proof-extra", "ban")
	assert.Equal(t, http.StatusRequestEntityTooLarge, oversized.Code)
	assert.Empty(t, oversized.Result().Header.Values("Set-Cookie"))

	resp := request(http.MethodGet, normalizedAsset, "", "challenge")
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "worker()", resp.Body.String())

	for _, path := range []string{asset, normalizedAsset + "&allow", asset + "?allow", asset + "?log", asset + "?unavailable"} {
		resp := request(http.MethodGet, path, "", "ban")
		assert.Equal(t, http.StatusForbidden, resp.Code, path)
	}
	ordinary := request(http.MethodGet, "/ordinary", "", "")
	assert.Equal(t, "origin", ordinary.Body.String())
}
