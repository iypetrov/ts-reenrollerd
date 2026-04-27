package main

import (
	"context"
	"time"

	"tailscale.com/client/tailscale/v2"
)

type KeyInfo struct {
	ID      string
	Key     string
	Expires time.Time
	Invalid bool
}

type TSClient struct {
	inner         *tailscale.Client
	tags          []string
	authKeyExpiry time.Duration
}

func NewTSClient(tailnet, oauthClientID, oauthClientSecret string, tags []string, authKeyExpiry time.Duration) *TSClient {
	return &TSClient{
		inner: &tailscale.Client{
			Tailnet: tailnet,
			Auth: &tailscale.OAuth{
				ClientID:     oauthClientID,
				ClientSecret: oauthClientSecret,
				Scopes:       []string{"all:write"},
			},
		},
		tags:          tags,
		authKeyExpiry: authKeyExpiry,
	}
}

func (c *TSClient) CreateAuthKey(ctx context.Context) (*KeyInfo, error) {
	var caps tailscale.KeyCapabilities
	caps.Devices.Create.Reusable = true
	caps.Devices.Create.Preauthorized = true
	caps.Devices.Create.Tags = c.tags

	key, err := c.inner.Keys().CreateAuthKey(ctx, tailscale.CreateKeyRequest{
		Capabilities:  caps,
		ExpirySeconds: int64(c.authKeyExpiry.Seconds()),
		Description:   "ts-reenrollerd auto-generated key",
	})
	if err != nil {
		return nil, err
	}

	return &KeyInfo{
		ID:      key.ID,
		Key:     key.Key,
		Expires: key.Expires,
		Invalid: key.Invalid,
	}, nil
}

func (c *TSClient) GetKey(ctx context.Context, id string) (*KeyInfo, error) {
	key, err := c.inner.Keys().Get(ctx, id)
	if err != nil {
		return nil, err
	}

	return &KeyInfo{
		ID:      key.ID,
		Expires: key.Expires,
		Invalid: key.Invalid,
	}, nil
}

func (c *TSClient) DeleteKey(ctx context.Context, id string) error {
	return c.inner.Keys().Delete(ctx, id)
}
