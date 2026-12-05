package romaineauth

import (
	"strings"
	"testing"

	"forgejo.romaine.life/ordos/buildinfo"
)

func stamp(t *testing.T, ver, repo, server, built string) {
	t.Helper()
	old := buildinfo.Current()
	t.Cleanup(func() { buildinfo.Use(old) })
	buildinfo.Use(buildinfo.Stamp{Repo: repo, Server: server, Version: ver, Built: built})
}

func TestVersionShowsTheStamp(t *testing.T) {
	stamp(t, "v1.4.0", "ordos/auth", "https://forgejo.romaine.life/", "2026-11-19T22:00:00.000Z")
	var out strings.Builder
	printVersion(&out)
	want := "romaine-auth v1.4.0\nfrom https://forgejo.romaine.life/ordos/auth\nbuilt 2026-11-19T22:00:00.000Z\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

func TestVersionSaysAnUnstampedBuildIsLocal(t *testing.T) {
	stamp(t, "", "", "", "")
	var out strings.Builder
	printVersion(&out)
	if out.String() != "romaine-auth: development build, not from CI\n" {
		t.Errorf("got %q", out.String())
	}
}
