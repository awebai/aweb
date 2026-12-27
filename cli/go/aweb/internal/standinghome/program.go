package standinghome

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// ProgramFile marks a seat as a program's: a member of its team that is no
// agent, such as a script on a timer (docs/program-seats.md). `aweb program
// add` writes it as soon as the seat's home exists. A client reads it before
// it does anything with the home, and lets the seat only send mail to its
// person. A client from before the file refuses the whole home (classify), so
// it cannot go around that.
const ProgramFile = "program.json"

const (
	programVersion  = 1
	maxProgramBytes = 4096
)

// ProgramState is how far a program's seat is: only a ready one sends.
type ProgramState string

const (
	ProgramMaking   ProgramState = "making"
	ProgramReady    ProgramState = "ready"
	ProgramRemoving ProgramState = "removing"
)

// Program is what the mark says of its seat. It holds no secret.
type Program struct {
	Version int          `json:"v"`
	Name    string       `json:"name"`
	Team    string       `json:"team"`
	Person  string       `json:"person"`
	State   ProgramState `json:"state"`
}

// ReadProgram reads the mark of the home at root, and nil for a home that has
// none. A mark that is there and cannot be read is an error: the home is a
// program's all the same.
func ReadProgram(root string) (*Program, error) {
	path := filepath.Join(root, ProgramFile)
	data, err := readRecord(path, maxProgramBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var program Program
	if err := json.Unmarshal(data, &program); err != nil {
		return nil, fmt.Errorf("%s is not the mark of a program's seat: %w", filepath.ToSlash(path), err)
	}
	known := program.State == ProgramMaking || program.State == ProgramReady || program.State == ProgramRemoving
	if program.Version != programVersion || strings.TrimSpace(program.Name) == "" || !known {
		return nil, fmt.Errorf("%s is not a mark that this client knows", filepath.ToSlash(path))
	}
	return &program, nil
}
