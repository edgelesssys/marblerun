// Copyright (c) Edgeless Systems GmbH.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package rest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/edgelesssys/marblerun/coordinator/server/handler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(req *http.Request) *http.Response

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req), nil
}

// newTestClient returns *http.Client with Transport replaced to avoid making real calls.
func newTestClient(fn roundTripFunc) *http.Client {
	return &http.Client{
		Transport: fn,
	}
}

func TestNewClientPinsCoordinatorCertificate(t *testing.T) {
	testCases := map[string]struct {
		delegated  bool
		modifyRoot func(*x509.Certificate)
		wantErr    string
	}{
		"trusted Coordinator": {},
		"delegated server certificate": {
			delegated: true,
			wantErr:   "does not match the trusted Coordinator certificate",
		},
		"expired trusted Coordinator": {
			modifyRoot: func(cert *x509.Certificate) {
				cert.NotAfter = time.Now().Add(-time.Minute)
			},
			wantErr: "certificate has expired",
		},
		"trusted Coordinator with wrong hostname": {
			modifyRoot: func(cert *x509.Certificate) {
				cert.IPAddresses = nil
			},
			wantErr: "doesn't contain any IP SANs",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Coordinator"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				IsCA:                  true,
				IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
			}
			if tc.modifyRoot != nil {
				tc.modifyRoot(template)
			}
			rootDER, err := x509.CreateCertificate(rand.Reader, template, template, &rootKey.PublicKey, rootKey)
			require.NoError(t, err)
			root, err := x509.ParseCertificate(rootDER)
			require.NoError(t, err)
			serverCert := tls.Certificate{Certificate: [][]byte{rootDER}, PrivateKey: rootKey}
			if tc.delegated {
				leafKey, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, keyErr)
				leafTemplate := *template
				leafTemplate.SerialNumber = big.NewInt(2)
				leafTemplate.Subject.CommonName = "Delegated server"
				leafTemplate.IsCA = false
				leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature
				leafDER, certErr := x509.CreateCertificate(rand.Reader, &leafTemplate, root, &leafKey.PublicKey, rootKey)
				require.NoError(t, certErr)
				leaf, parseErr := x509.ParseCertificate(leafDER)
				require.NoError(t, parseErr)
				roots := x509.NewCertPool()
				roots.AddCert(root)
				// Prove that ordinary TLS verification would accept this certificate.
				_, verifyErr := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"})
				require.NoError(t, verifyErr)
				serverCert = tls.Certificate{Certificate: [][]byte{leafDER, rootDER}, PrivateKey: leafKey}
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, writeErr := io.WriteString(w, `{"status":"success","data":"response data"}`)
				assert.NoError(t, writeErr)
			}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
			server.StartTLS()
			defer server.Close()

			client, err := NewClient(strings.TrimPrefix(server.URL, "https://"), root, nil)
			require.NoError(t, err)
			defer client.client.CloseIdleConnections()
			data, err := client.Get(context.Background(), "status", nil)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				assert.Nil(t, data)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []byte("response data"), data)
		})
	}
}

func TestGet(t *testing.T) {
	require := require.New(t)
	defaultResponseFunc := func(_ *http.Request) *http.Response {
		response := handler.GeneralResponse{
			Message: "response message",
			Data:    "response data",
		}
		res, err := json.Marshal(response)
		require.NoError(err)

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(res)),
			Header:     make(http.Header),
		}
	}

	testCases := map[string]struct {
		roundTripFunc roundTripFunc
		body          io.Reader
		queryParams   []string
		wantResponse  []byte
		wantErr       bool
	}{
		"success": {
			roundTripFunc: defaultResponseFunc,
			wantResponse:  []byte("response data"),
		},
		"success with query params": {
			roundTripFunc: defaultResponseFunc,
			queryParams:   []string{"key1", "value1", "key2", "value2"},
			wantResponse:  []byte("response data"),
		},
		"success with body": {
			roundTripFunc: defaultResponseFunc,
			body:          strings.NewReader("request body"),
			wantResponse:  []byte("response data"),
		},
		"odd number of query params": {
			roundTripFunc: defaultResponseFunc,
			queryParams:   []string{"key1", "value1", "key2"},
			wantErr:       true,
		},
		"server error": {
			roundTripFunc: func(_ *http.Request) *http.Response {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(&bytes.Reader{}),
					Header:     make(http.Header),
				}
			},
			wantErr: true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)

			client := &Client{
				client: newTestClient(tc.roundTripFunc),
				host:   "unit-test",
			}

			res, err := client.Get(context.Background(), "unit-test", tc.body, tc.queryParams...)
			if tc.wantErr {
				assert.Error(err)
				return
			}

			assert.NoError(err)
			assert.Equal(tc.wantResponse, res)
		})
	}
}

func TestGetWithCertChain(t *testing.T) {
	peerChain := []*x509.Certificate{
		{Raw: []byte("server certificate")},
		{Raw: []byte("intermediate certificate")},
		{Raw: []byte("root certificate")},
	}
	testCases := map[string]struct {
		tlsState  *tls.ConnectionState
		wantChain []*x509.Certificate
	}{
		"full peer chain": {
			tlsState: &tls.ConnectionState{
				PeerCertificates: peerChain,
			},
			wantChain: peerChain,
		},
		"root omitted by server": {
			tlsState: &tls.ConnectionState{
				PeerCertificates: peerChain[:2],
				VerifiedChains:   [][]*x509.Certificate{peerChain},
			},
			wantChain: peerChain[:2],
		},
		"no TLS state": {},
		"no peer certificates": {
			tlsState: &tls.ConnectionState{},
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			client := &Client{
				client: newTestClient(func(req *http.Request) *http.Response {
					assert.Equal(t, http.MethodGet, req.Method)
					assert.Equal(t, "/quote", req.URL.Path)
					assert.Equal(t, "test nonce", req.URL.Query().Get("nonce"))
					assert.Equal(t, "other value", req.URL.Query().Get("other"))
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"status":"success","data":"response data"}`)),
						TLS:        tc.tlsState,
					}
				}),
				host: "unit-test",
			}

			data, chain, err := client.GetWithCertChain(context.Background(), "/quote", nil, "nonce", "test nonce", "other", "other value")
			require.NoError(t, err)
			assert.Equal(t, []byte("response data"), data)
			assert.Equal(t, tc.wantChain, chain)
		})
	}
}

func TestPost(t *testing.T) {
	require := require.New(t)
	defaultResponseFunc := func(_ *http.Request) *http.Response {
		response := handler.GeneralResponse{
			Message: "response message",
			Data:    "response data",
		}
		res, err := json.Marshal(response)
		require.NoError(err)

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(res)),
			Header:     make(http.Header),
		}
	}

	testCases := map[string]struct {
		roundTripFunc roundTripFunc
		body          io.Reader
		wantResponse  []byte
		wantErr       bool
	}{
		"success": {
			roundTripFunc: defaultResponseFunc,
			wantResponse:  []byte("response data"),
		},
		"success with body": {
			roundTripFunc: defaultResponseFunc,
			body:          strings.NewReader("request body"),
			wantResponse:  []byte("response data"),
		},
		"server error": {
			roundTripFunc: func(_ *http.Request) *http.Response {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(&bytes.Reader{}),
					Header:     make(http.Header),
				}
			},
			wantErr: true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)

			client := &Client{
				client: newTestClient(tc.roundTripFunc),
				host:   "unit-test",
			}

			res, err := client.Post(context.Background(), "unit-test", "test", tc.body)
			if tc.wantErr {
				assert.Error(err)
				return
			}

			assert.NoError(err)
			assert.Equal(tc.wantResponse, res)
		})
	}
}
