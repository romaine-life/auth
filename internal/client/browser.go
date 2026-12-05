package client

import (
	"context"
	"errors"
	"time"

	at "forgejo.romaine.life/ordos/language/gen/go"
)

// openBrowser opens the sign-in page. In a world it is handed to the PC by the world
// romaine-auth runs in (OutsideOpen), outside every job the world holds, so the browser
// is no longer the world's and outlives the pane that asked (kb
// ordos-windows-apps-handed-to-windows). A romaine-auth in no world (a task or service
// past the fence) has no container to leave and opens it as the PC does. Tests stand in
// for it.
var openBrowser = func(target string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mine, err := at.ConnectCaller(ctx)
	if errors.Is(err, at.ErrNoWorld) {
		return openOutsideWorld(target)
	}
	if err != nil {
		return err
	}
	defer mine.World.Close()
	return mine.World.OutsideOpen(ctx, &at.OutsideOpen{Program: &at.Program{Argv: []string{target}}})
}
