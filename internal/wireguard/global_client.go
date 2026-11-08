package wireguard

import (
	"context"
	"errors"
	"fmt"
)

type GlobalClient struct {
	client  *Client
	network *GlobalManager
}

func NewGlobalClient(client *Client, network *GlobalManager) (*GlobalClient, error) {
	if client == nil || network == nil {
		return nil, errors.New("global client requires client and network manager")
	}
	return &GlobalClient{client: client, network: network}, nil
}

func (c *GlobalClient) Connect(ctx context.Context, clientConfig ClientConfig, plan GlobalPlan) error {
	if err := c.client.Connect(ctx, clientConfig); err != nil {
		return err
	}
	if err := c.network.Apply(ctx, plan); err != nil {
		_ = c.client.Disconnect(context.Background())
		return fmt.Errorf("apply global network policy: %w", err)
	}
	return nil
}

func (c *GlobalClient) Disconnect(ctx context.Context) error {
	networkErr := c.network.Restore(ctx)
	clientErr := c.client.Disconnect(ctx)
	if networkErr != nil && clientErr != nil {
		return fmt.Errorf("restore global network and disconnect client: %v; %w", networkErr, clientErr)
	}
	if networkErr != nil {
		return fmt.Errorf("restore global network: %w", networkErr)
	}
	if clientErr != nil {
		return fmt.Errorf("disconnect client: %w", clientErr)
	}
	return nil
}

func (c *GlobalClient) Reconnect(ctx context.Context, clientConfig ClientConfig, plan GlobalPlan) error {
	if err := c.Disconnect(ctx); err != nil {
		return err
	}
	return c.Connect(ctx, clientConfig, plan)
}
