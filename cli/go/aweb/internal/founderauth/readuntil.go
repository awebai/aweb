package founderauth

import (
	"context"

	"golang.org/x/term"
)

// ReadUntil returns what read returns, or ctx's error as soon as ctx ends
// first. read may block on a terminal or on a pipe that never ends, and
// nothing can interrupt it, so it runs on its own goroutine and is left
// behind: the command returns, releases its sign-in lock and exits, instead
// of waiting past its own deadline. When terminal is a terminal's file
// descriptor (-1 for none), its state as ReadUntil found it is restored if
// ctx ends first, so a prompt that turned echo off does not leave it off.
func ReadUntil(ctx context.Context, terminal int, read func() (string, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var restore func()
	if terminal >= 0 {
		if state, err := term.GetState(terminal); err == nil {
			restore = func() { _ = term.Restore(terminal, state) }
		}
	}
	type answer struct {
		text string
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		text, err := read()
		done <- answer{text, err}
	}()
	select {
	case a := <-done:
		return a.text, a.err
	case <-ctx.Done():
		if restore != nil {
			restore()
		}
		return "", ctx.Err()
	}
}
