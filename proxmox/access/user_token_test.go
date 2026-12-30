/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package access

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bpg/terraform-provider-proxmox/proxmox/api"
)

func TestIsNoSuchTokenErr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{
			"token gone",
			&api.HTTPError{Code: http.StatusInternalServerError, Message: "no such token 'ci' for user 'bot@pve'"},
			true,
		},
		{
			"user gone",
			fmt.Errorf("wrapped: %w", &api.HTTPError{Code: http.StatusInternalServerError, Message: "no such user ('bot@pve')"}),
			true,
		},
		{
			"other server error",
			&api.HTTPError{Code: http.StatusInternalServerError, Message: "deleting token failed: got lock timeout"},
			false,
		},
		{"not an HTTP error", errors.New("no such token 'ci' for user 'bot@pve'"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, isNoSuchTokenErr(tt.err))
		})
	}
}

func TestGetUserToken(t *testing.T) {
	t.Parallel()

	const (
		forbidden = `{"data":null,"message":"Permission check failed\n"}`
		tokenList = `{"data":[
			{"userid":"other@pve","groups":"","tokens":[{"tokenid":"ci","privsep":1,"expire":0}]},
			{"userid":"bot@pve","groups":"","tokens":[
				{"tokenid":"old","privsep":1,"expire":0},
				{"tokenid":"ci","privsep":0,"expire":1893456000,"comment":"from the list"}
			]}
		]}`
	)

	tests := []struct {
		name         string
		directStatus int
		directBody   string
		listStatus   int // 0 when the list must not be read
		listBody     string
		wantComment  string
		wantGone     bool
		wantCode     int
	}{
		{
			name:         "direct read",
			directStatus: http.StatusOK,
			directBody:   `{"data":{"privsep":0,"expire":1893456000,"comment":"direct"}}`,
			wantComment:  "direct",
		},
		{
			name:         "other errors don't read the list",
			directStatus: http.StatusUnauthorized,
			directBody:   `{"data":null}`,
			wantCode:     http.StatusUnauthorized,
		},
		{
			name:         "forbidden, token in the list",
			directStatus: http.StatusForbidden,
			directBody:   forbidden,
			listStatus:   http.StatusOK,
			listBody:     tokenList,
			wantComment:  "from the list",
		},
		{
			name:         "forbidden, user in the list without the token",
			directStatus: http.StatusForbidden,
			directBody:   forbidden,
			listStatus:   http.StatusOK,
			listBody:     `{"data":[{"userid":"bot@pve","tokens":[]}]}`,
			wantGone:     true,
		},
		{
			name:         "forbidden, user not in the list",
			directStatus: http.StatusForbidden,
			directBody:   forbidden,
			listStatus:   http.StatusOK,
			listBody:     `{"data":[{"userid":"other@pve","tokens":[{"tokenid":"ci"}]}]}`,
			wantCode:     http.StatusForbidden,
		},
		{
			name:         "forbidden, list has no token details",
			directStatus: http.StatusForbidden,
			directBody:   forbidden,
			listStatus:   http.StatusOK,
			listBody:     `{"data":[{"userid":"bot@pve"}]}`,
			wantCode:     http.StatusForbidden,
		},
		{
			name:         "forbidden, list forbidden too",
			directStatus: http.StatusForbidden,
			directBody:   forbidden,
			listStatus:   http.StatusForbidden,
			listBody:     forbidden,
			wantCode:     http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				status, body := tt.directStatus, tt.directBody

				switch r.URL.Path {
				case "/api2/json/access/users/bot@pve/token/ci":
				case "/api2/json/access/users":
					assert.NotZero(t, tt.listStatus, "read the user list")
					assert.Equal(t, "1", r.URL.Query().Get("full"))

					status, body = tt.listStatus, tt.listBody
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)

				_, err := w.Write([]byte(body))
				assert.NoError(t, err)
			}))
			t.Cleanup(server.Close)

			conn, err := api.NewConnection(server.URL, true, "", nil)
			require.NoError(t, err)

			creds, err := api.NewCredentials("", "", "", "auditor@pve!token=test", "", "")
			require.NoError(t, err)

			c, err := api.NewClient(creds, conn)
			require.NoError(t, err)

			token, err := (&Client{Client: c}).GetUserToken(t.Context(), "bot@pve", "ci")

			assert.Equal(t, tt.wantGone, errors.Is(err, api.ErrResourceDoesNotExist))

			if tt.wantCode != 0 {
				var httpErr *api.HTTPError

				require.ErrorAs(t, err, &httpErr)
				assert.Equal(t, tt.wantCode, httpErr.Code)
			}

			if tt.wantComment != "" {
				require.NoError(t, err)
				assert.Equal(t, tt.wantComment, *token.Comment)
				assert.False(t, bool(*token.PrivSeparate))
				assert.EqualValues(t, 1893456000, *token.ExpirationDate)
			} else {
				require.Error(t, err)
			}
		})
	}
}
