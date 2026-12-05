// romaine-auth's own executable, for this repo's tests and `go run`; in the world it is
// ordos's romaine-auth role (app/romaine-auth).
package main

import (
	"os"

	romaineauth "forgejo.romaine.life/ordos/auth/app/romaine-auth"
)

func main() { os.Exit(romaineauth.Run(os.Args[1:])) }
