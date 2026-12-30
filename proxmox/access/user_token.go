/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/bpg/terraform-provider-proxmox/proxmox/api"
)

func (c *Client) userTokensPath(id string) string {
	return fmt.Sprintf("%s/%s/token", c.usersPath(), url.PathEscape(id))
}

func (c *Client) userTokenPath(userid, id string) string {
	return fmt.Sprintf("%s/%s", c.userTokensPath(userid), url.PathEscape(id))
}

// CreateUserToken creates a user token.
func (c *Client) CreateUserToken(
	ctx context.Context,
	userid string,
	id string,
	d *UserTokenCreateRequestBody,
) (string, error) {
	resBody := &UserTokenCreateResponseBody{}

	err := c.DoRequest(ctx, http.MethodPost, c.userTokenPath(userid, id), d, resBody)
	if err != nil {
		return "", fmt.Errorf("error creating user token: %w", err)
	}

	return resBody.Data.FullTokenID + "=" + resBody.Data.Value, nil
}

// DeleteUserToken deletes an user token.
func (c *Client) DeleteUserToken(ctx context.Context, userid string, id string) error {
	err := c.DoRequest(ctx, http.MethodDelete, c.userTokenPath(userid, id), nil, nil)
	if err != nil {
		if isNoSuchTokenErr(err) {
			err = errors.Join(api.ErrResourceDoesNotExist, err)
		}

		return fmt.Errorf("error deleting user token: %w", err)
	}

	return nil
}

// GetUserToken retrieves a user token. PVE only lets the user itself, or someone with User.Modify on it,
// read a token directly, but also includes tokens in the user list, which Sys.Audit is enough to read.
func (c *Client) GetUserToken(ctx context.Context, userid string, id string) (*UserTokenGetResponseData, error) {
	resBody := &UserTokenGetResponseBody{}

	err := c.DoRequest(ctx, http.MethodGet, c.userTokenPath(userid, id), nil, resBody)
	if err != nil {
		if isNoSuchTokenErr(err) {
			err = errors.Join(api.ErrResourceDoesNotExist, err)
		}

		var httpErr *api.HTTPError
		if errors.As(err, &httpErr) && httpErr.Code == http.StatusForbidden {
			return c.getUserTokenFromUserList(ctx, userid, id, err)
		}

		return nil, fmt.Errorf("error retrieving user token: %w", err)
	}

	if resBody.Data == nil {
		return nil, api.ErrNoDataObjectInResponse
	}

	return resBody.Data, nil
}

// getUserTokenFromUserList looks a token up in the user list. PVE leaves out users the caller may not see, so
// a missing user doesn't mean the token is gone: that returns forbiddenErr, the error from the direct read.
func (c *Client) getUserTokenFromUserList(
	ctx context.Context,
	userid string,
	id string,
	forbiddenErr error,
) (*UserTokenGetResponseData, error) {
	resBody := &userTokensInUserListResponseBody{}

	err := c.DoRequest(ctx, http.MethodGet, c.usersPath(), &userListRequestBody{Full: true}, resBody)
	if err != nil {
		return nil, fmt.Errorf("error retrieving user token: %w", errors.Join(forbiddenErr, err))
	}

	for _, user := range resBody.Data {
		if user.ID != userid || user.Tokens == nil {
			continue
		}

		for _, token := range user.Tokens {
			if token.TokenID == id {
				return &token.UserTokenGetResponseData, nil
			}
		}

		return nil, fmt.Errorf("error retrieving user token: no token '%s' for user '%s': %w", id, userid, api.ErrResourceDoesNotExist)
	}

	return nil, fmt.Errorf("error retrieving user token: %w", forbiddenErr)
}

// ListUserTokens retrieves a list of user tokens.
func (c *Client) ListUserTokens(ctx context.Context, userid string) ([]*UserTokenListResponseData, error) {
	resBody := &UserTokenListResponseBody{}

	err := c.DoRequest(ctx, http.MethodGet, c.userTokensPath(userid), nil, resBody)
	if err != nil {
		return nil, fmt.Errorf("error listing user tokens: %w", err)
	}

	if resBody.Data == nil {
		return nil, api.ErrNoDataObjectInResponse
	}

	return resBody.Data, nil
}

// UpdateUserToken updates the user token.
func (c *Client) UpdateUserToken(ctx context.Context, userid string, id string, d *UserTokenUpdateRequestBody) error {
	err := c.DoRequest(ctx, http.MethodPut, c.userTokenPath(userid, id), d, nil)
	if err != nil {
		return fmt.Errorf("error updating user token: %w", err)
	}

	return nil
}

// isNoSuchTokenErr matches the messages that PVE returns (via HTTP 500) when reading or deleting a token
// that does not exist: "no such token '<token>' for user '<user>'", or "no such user ('<user>')" when the
// user itself is gone.
func isNoSuchTokenErr(err error) bool {
	var httpErr *api.HTTPError
	if !errors.As(err, &httpErr) {
		return false
	}

	return strings.Contains(httpErr.Message, "no such token '") || isNoSuchUserErr(err)
}
