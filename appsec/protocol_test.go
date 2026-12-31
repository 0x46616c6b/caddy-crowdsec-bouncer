package appsec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/testutils"
)

func TestChallengeExchange(t *testing.T) {
	for _, tt := range []struct {
		alpn, version string
	}{
		{"http/1.1", "11"},
		{"h2", "20"},
		{"h3", "30"},
	} {
		t.Run(tt.alpn, func(t *testing.T) {
			testChallengeExchange(t, tt.alpn, tt.version)
		})
	}
}

// Use a short-lived certificate trusted only by the test client.
func challengeCertificate(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(cert))
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), roots
}

func testChallengeExchange(t *testing.T, alpn, version string) {
	const challengePath = "/crowdsec-internal/challenge/"
	const ip = "2001:db8::1"
	const cookie = "__crowdsec_challenge=opaque"
	const proof = `{"proof":"example"}`
	var checks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Keep the Local API and AppSec startup probes out of the request counts.
		if r.URL.Path == "/v1/decisions" {
			_, _ = io.WriteString(w, "[]")
			return
		}
		if r.Header.Get("X-Crowdsec-Appsec-Host") == "localhost" && r.Header.Get("X-Crowdsec-Appsec-Ip") == "127.0.0.1" {
			_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
			return
		}
		checks.Add(1)
		assert.Equal(t, ip, r.Header.Get("X-Crowdsec-Appsec-Ip"))
		assert.Equal(t, "test-key", r.Header.Get("X-Crowdsec-Appsec-Api-Key"))
		assert.Equal(t, version, r.Header.Get("X-Crowdsec-Appsec-Http-Version"))
		uri := r.Header.Get("X-Crowdsec-Appsec-Uri")
		if uri == "/stream" {
			// Ordinary streams have no bounded proof to buffer. AppSec sees
			// just the headers while the origin must still get the body.
			assert.Equal(t, http.MethodPost, r.Header.Get("X-Crowdsec-Appsec-Verb"))
			assert.Equal(t, http.MethodGet, r.Method)
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Empty(t, body)
			_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
			return
		}
		assert.Equal(t, r.Method, r.Header.Get("X-Crowdsec-Appsec-Verb"))
		if uri == "/" && r.Header.Get("Cookie") == cookie+"; session=abc" {
			_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
			return // AppSec alone decides whether the cookie is valid.
		}

		if uri == challengePath+"offline.js" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		switch uri {
		case "/":
			_, _ = io.WriteString(w, `{"action":"challenge","user_body_content":"<html>check</html>",
				"user_headers":{"Content-Type":["text/html"],"Content-Security-Policy":["script-src 'self'"]}}`)
		case challengePath + "pow-worker.js?v=a%2Fb":
			_, _ = io.WriteString(w, `{"action":"challenge","http_status":200,"user_body_content":"worker()",
				"user_headers":{"Content-Type":["text/javascript"]}}`)
		case challengePath + "submit":
			assert.Equal(t, http.MethodPost, r.Method)
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, int64(len(proof)), r.ContentLength)
			assert.Equal(t, proof, string(body))
			_, _ = io.WriteString(w, `{"action":"challenge","user_body_content":"{\"status\":\"ok\"}",
				"user_cookies":["__crowdsec_challenge=opaque; Path=/; HttpOnly","other=2; Secure"]}`)
		case "/grant":
			_, _ = io.WriteString(w, `{"action":"challenge","http_status":307,"user_headers":{"Location":["/"]},
				"user_body_content":"redirect","user_cookies":["__crowdsec_challenge=opaque; Path=/"]}`)
		default:
			t.Errorf("unexpected URI %q", uri)
		}
	}))
	t.Cleanup(server.Close)

	cert, key, roots := challengeCertificate(t)
	h := testutils.NewHarness(t)
	// The harness probes TCP. Caddy also needs UDP on that port for QUIC.
	testutils.WaitFor(t, 2*time.Second, func() bool {
		conn, err := net.ListenPacket("udp", h.HTTPAddr)
		if err != nil {
			h.HTTPAddr = testutils.FreeAddr(t)
			return false
		}
		require.NoError(t, conn.Close())
		return true
	}, "no loopback port available for both TCP and UDP")
	h.Load(t, fmt.Sprintf(`{
		"admin":{"listen":%q,"config":{"persist":false}},
		"apps":{
			"tls":{"certificates":{"load_pem":[{"certificate":%q,"key":%q}]}},
			"crowdsec":{"api_url":%q,"api_key":"test-key","enable_streaming":false,"appsec_url":%q,
				"enable_caddy_error":true,"appsec_fail_open":true,"appsec_max_body_bytes":%d},
			"http":{"servers":{"test":{
				"listen":[%q],"automatic_https":{"disable":true},
				"protocols":["h1","h2","h3"],"tls_connection_policies":[{}],
				"trusted_proxies":{"source":"static","ranges":["127.0.0.1/32"]},
				"client_ip_headers":["X-Forwarded-For"],
				"routes":[{"handle":[{"handler":"appsec"},{"handler":"static_response","body":"origin{http.request.body}"}]}]
			}}}
		}
	}`, h.AdminAddr, cert, key, server.URL+"/", server.URL, len(proof), h.HTTPAddr))

	// Pin the client and check ALPN on every response so a fallback
	// cannot silently turn a protocol regression into a passing test.
	tlsConfig := &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		NextProtos: []string{alpn},
		MinVersion: tls.VersionTLS13,
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if alpn == "h3" {
		tr := &http3.Transport{TLSClientConfig: tlsConfig}
		client.Transport = tr
		defer func() { _ = tr.Close() }()
	} else {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(alpn == "http/1.1")
		protocols.SetHTTP2(alpn == "h2")
		client.Transport = &http.Transport{Protocols: protocols, TLSClientConfig: tlsConfig}
		defer client.CloseIdleConnections()
	}

	send := func(path string, data io.Reader, cookies string, wantChecks int32) (*http.Response, string) {
		t.Helper()
		method := http.MethodGet
		if data != nil {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(t.Context(), method, "https://"+h.HTTPAddr+path, data)
		require.NoError(t, err)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Crowdsec-Appsec-Ip", "192.0.2.1")
		req.Header.Set("X-Crowdsec-Appsec-Http-Version", "10")
		if cookies != "" {
			req.Header.Set("Cookie", cookies)
		}
		if data != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		before := checks.Load()
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.NotNil(t, resp.TLS)
		require.Equal(t, alpn, resp.TLS.NegotiatedProtocol)
		assert.Equal(t, wantChecks, checks.Load()-before, "AppSec checks for %s", path)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, string(body)
	}

	resp, body := send("/", nil, "", 1)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "<html>check</html>", body)
	assert.Equal(t, "text/html", resp.Header.Get("Content-Type"))
	assert.Equal(t, "script-src 'self'", resp.Header.Get("Content-Security-Policy"))

	resp, body = send(challengePath+"pow-worker.js?v=a%2Fb", nil, "", 1)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "worker()", body)
	assert.Equal(t, "text/javascript", resp.Header.Get("Content-Type"))

	// Wrapping a reader hides its length from net/http and quic-go.
	for _, data := range []io.Reader{strings.NewReader(proof), io.NopCloser(strings.NewReader(proof))} {
		resp, body = send(challengePath+"submit", data, "", 1)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.JSONEq(t, `{"status":"ok"}`, body)
		assert.Equal(t, []string{cookie + "; Path=/; HttpOnly; Secure", "other=2; Secure"}, resp.Header.Values("Set-Cookie"))
	}

	resp, body = send("/", nil, cookie+"; session=abc", 1)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "origin", body)

	resp, body = send("/grant", nil, "", 1)
	assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	assert.Equal(t, "/", resp.Header.Get("Location"))
	assert.Equal(t, cookie+"; Path=/; Secure", resp.Header.Get("Set-Cookie"))
	assert.Equal(t, "redirect", body)

	oversized := proof + " "
	for _, data := range []io.Reader{strings.NewReader(oversized), io.NopCloser(strings.NewReader(oversized))} {
		resp, _ = send(challengePath+"submit", data, "", 0)
		assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
		assert.Empty(t, resp.Header.Values("Set-Cookie"))
	}
	resp, _ = send(challengePath+"offline.js", nil, "", 1)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Empty(t, resp.Header.Values("Set-Cookie"))

	if alpn != "http/1.1" {
		resp, body = send("/stream", io.NopCloser(strings.NewReader("payload")), "", 1)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "originpayload", body)
	}
}
