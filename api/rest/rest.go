// Copyright (c) Edgeless Systems GmbH.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package rest provides methods and functions to communicate
// with the MarbleRun Coordinator using its REST API.
package rest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/tidwall/gjson"
)

// Endpoints of the MarbleRun Coordinator REST API.
const (
	ManifestEndpoint         = "manifest"
	UpdateEndpoint           = "update"
	UpdateCancelEndpoint     = "update-cancel"
	UpdateStatusEndpoint     = "update-manifest"
	QuoteEndpoint            = "quote"
	RecoverEndpoint          = "recover"
	SecretEndpoint           = "secrets"
	StatusEndpoint           = "status"
	SignQuoteEndpoint        = "sign-quote"
	MonotonicCounterEndpoint = "monotonic-counter"
	V2API                    = "/api/v2/"
	ContentJSON              = "application/json"
	ContentPlain             = "text/plain"
)

const (
	statusField  = "status"
	messageField = "message"
	dataField    = "data"
)

// RequestFailedError is returned when an HTTP request to the Coordinator fails.
// It contains the HTTP status code, as well as the JSend status, message and data fields.
type RequestFailedError struct {
	HTTPStatusCode int
	Status         string
	Message        string
	Data           []byte
	method         string
	url            string
}

// NewRequestFailedError creates a new RequestFailedError.
func NewRequestFailedError(method, url string, httpStatusCode int, status, message string, data []byte) error {
	return &RequestFailedError{
		Status:         status,
		HTTPStatusCode: httpStatusCode,
		Message:        message,
		Data:           data,
		method:         method,
		url:            url,
	}
}

// Error returns the error message.
func (e *RequestFailedError) Error() string {
	return fmt.Sprintf(
		"%s %s: %d %s: %s: %s",
		e.method, e.url,
		e.HTTPStatusCode, http.StatusText(e.HTTPStatusCode),
		e.Status, e.Message,
	)
}

// IsNotAllowedErr checks if the error is a [RequestFailedError] with HTTP status code 405 (Method Not Allowed).
func IsNotAllowedErr(err error) bool {
	var reqErr *RequestFailedError
	return errors.As(err, &reqErr) && reqErr.HTTPStatusCode == http.StatusMethodNotAllowed
}

// Client is a REST client for the MarbleRun Coordinator.
type Client struct {
	client *http.Client
	host   string
}

// NewClient creates and returns an http client using the given certificate of the server.
// An optional clientCert can be used to enable client authentication.
func NewClient(host string, rootCert *x509.Certificate, clientCert *tls.Certificate) (*Client, error) {
	tlsConfig := &tls.Config{
		RootCAs: x509.NewCertPool(),
	}
	if clientCert != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCert}
	}
	if rootCert == nil {
		tlsConfig.InsecureSkipVerify = true
	} else {
		tlsConfig.RootCAs.AddCert(rootCert)
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("missing Coordinator TLS certificate")
			}
			if !state.PeerCertificates[0].Equal(rootCert) {
				return errors.New("Coordinator TLS certificate does not match the trusted Coordinator certificate")
			}
			return nil
		}
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
	return &Client{
		client: client,
		host:   host,
	}, nil
}

// Get sends a GET request to the Coordinator under the specified path.
// If body is non nil, it is sent as the request body.
// Query parameters can be provided as a list of strings, where each pair of strings is a key-value pair.
// On success, the data field of the JSON response is returned.
func (c *Client) Get(ctx context.Context, path string, body io.Reader, queryParameters ...string) ([]byte, error) {
	data, _, err := c.GetWithCertChain(ctx, path, body, queryParameters...)
	return data, err
}

// GetWithCertChain sends a GET request and returns the data field of the JSON response
// together with the certificate chain presented by the server for that response.
// The chain is in peer order, with the server certificate first, and may omit the root.
// It is not verified when the client was created without a trusted root certificate.
// If the response has no TLS state, the chain is nil.
// Query parameters are provided as key-value pairs, as with Get.
func (c *Client) GetWithCertChain(ctx context.Context, path string, body io.Reader, queryParameters ...string) ([]byte, []*x509.Certificate, error) {
	if len(queryParameters)%2 != 0 {
		return nil, nil, errors.New("query parameters must be provided in pairs")
	}
	query := url.Values{}
	for i := range len(queryParameters) / 2 {
		query.Add(queryParameters[2*i], queryParameters[2*i+1])
	}

	uri := url.URL{Scheme: "https", Host: c.host, Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri.String(), body)
	if err != nil {
		return nil, nil, err
	}

	return c.do(req)
}

// Post sends a POST request to the Coordinator under the specified path.
// Optionally, a body can be provided.
func (c *Client) Post(ctx context.Context, path, contentType string, body io.Reader) ([]byte, error) {
	uri := url.URL{Scheme: "https", Host: c.host, Path: path}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri.String(), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	data, _, err := c.do(req)
	return data, err
}

func (c *Client) do(req *http.Request) ([]byte, []*x509.Certificate, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}

	status := gjson.GetBytes(respBody, statusField).String()
	msg := gjson.GetBytes(respBody, messageField).String()
	data := []byte(gjson.GetBytes(respBody, dataField).String())

	switch resp.StatusCode {
	case http.StatusOK:
		var certChain []*x509.Certificate
		if resp.TLS != nil {
			certChain = resp.TLS.PeerCertificates
		}
		return data, certChain, nil
	case http.StatusUnauthorized:
		return nil, nil, fmt.Errorf("%s %s: authorizing user: %s", req.Method, req.URL.String(), msg)
	case http.StatusMethodNotAllowed:
		return nil, nil, NewRequestFailedError(req.Method, req.URL.String(), resp.StatusCode, status, msg, data)
	default:
		return nil, nil, NewRequestFailedError(req.Method, req.URL.String(), resp.StatusCode, status, msg, data)
	}
}
