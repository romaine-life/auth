package romaineauth

import (
	"fmt"
	"io"
	"strings"

	"forgejo.romaine.life/ordos/buildinfo"
)

// printVersion writes romaine-auth's stamp: buildinfo's, which the release suite stamps
// with -ldflags -X (.goreleaser.yaml) and which ordos sets to this role's own when the
// role starts (one Go archive holds every role, so a stamp in this package couldn't be
// told apart from the others'). A local build has none.
func printVersion(out io.Writer) {
	stamp := buildinfo.Current()
	if stamp.Version == "" {
		fmt.Fprintln(out, "romaine-auth: development build, not from CI")
		return
	}
	fmt.Fprintln(out, "romaine-auth", stamp.Version)
	if stamp.Repo != "" && stamp.Server != "" {
		fmt.Fprintln(out, "from", strings.TrimRight(stamp.Server, "/")+"/"+stamp.Repo)
	}
	if stamp.Built != "" {
		fmt.Fprintln(out, "built", stamp.Built)
	}
}
