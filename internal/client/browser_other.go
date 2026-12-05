//go:build !windows

package client

import (
	"os/exec"
	"runtime"
)

func openOutsideWorld(target string) error {
	program := "xdg-open"
	if runtime.GOOS == "darwin" {
		program = "/usr/bin/open"
	}
	return exec.Command(program, target).Run()
}
