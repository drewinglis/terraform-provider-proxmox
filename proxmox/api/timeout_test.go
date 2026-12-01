/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package api

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// A live PVE can't be made to stop answering mid-handshake, so this uses a listener that accepts connections and
// never speaks TLS.
func TestConnectionTimesOutSilentEndpoint(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		var held []net.Conn

		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()

		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}

			held = append(held, c)
		}
	}()

	conn, err := NewConnection("https://"+listener.Addr().String()+"/", true, "", nil)
	require.NoError(t, err)

	// Without the transport's own timeout, the request would wait out this deadline instead.
	ctx, cancel := context.WithTimeout(context.Background(), 2*tlsHandshakeTimeout)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, conn.endpoint+"/api2/json/version", nil)
	require.NoError(t, err)

	res, err := conn.httpClient.Do(req)
	if res != nil {
		_ = res.Body.Close()
	}

	require.ErrorContains(t, err, "TLS handshake timeout")
}
