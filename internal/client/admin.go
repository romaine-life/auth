package client

import (
	"context"
	"encoding/json"
	"errors"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

func SetMachineGrants(ctx context.Context, subject string, apps json.RawMessage) error {
	if !json.Valid(apps) {
		return errors.New("grants must be JSON")
	}
	token, err := authclient.ReadHumanToken(authclient.ConfigDir())
	if err != nil {
		return err
	}
	var result any
	return post(ctx, authclient.BaseURL+"/api/admin/machines/grants", map[string]any{"subject": subject, "apps": apps}, token, &result)
}
