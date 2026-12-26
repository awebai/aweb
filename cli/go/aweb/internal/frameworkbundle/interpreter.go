package frameworkbundle

import (
	"regexp"
	"strconv"
	"strings"
)

// SupportedNode is the framework's engines.node range, which host Node must
// satisfy (docs/design/aweb-cli.md section 2.8.1, The host interpreter).
const SupportedNode = "^22.13.0 || >=23.4.0"

// SupportedNodeWords is SupportedNode for a person.
const SupportedNodeWords = "Node.js 22 from 22.13 on, or 23.4 or newer"

// ReasonNodeUnsupported is the framework's code for an interpreter outside
// SupportedNode.
const ReasonNodeUnsupported = "E_NODE_UNSUPPORTED"

// Interpreter is an admitted host Node, by its canonical path.
type Interpreter struct {
	Path    string
	Version string // without the leading v
}

var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// inSupportedRange reports whether a release version such as 22.13.0 is in
// SupportedNode. Each alternative is ^X.Y.Z (X.Y.Z or later within major X)
// or >=X.Y.Z; a version that is not three numbers is in none.
func inSupportedRange(version string) bool {
	found, ok := versionNumbers(version)
	if !ok {
		return false
	}
	for _, alternative := range strings.Split(SupportedNode, " || ") {
		operator, floor := "^", strings.TrimPrefix(alternative, "^")
		if strings.HasPrefix(alternative, ">=") {
			operator, floor = ">=", strings.TrimPrefix(alternative, ">=")
		}
		bound, _ := versionNumbers(floor)
		if atLeast(found, bound) && (operator == ">=" || found[0] == bound[0]) {
			return true
		}
	}
	return false
}

func versionNumbers(version string) ([3]int, bool) {
	match := releaseVersion.FindStringSubmatch(version)
	if match == nil {
		return [3]int{}, false
	}
	var numbers [3]int
	for i := range numbers {
		n, err := strconv.Atoi(match[i+1])
		if err != nil {
			return [3]int{}, false
		}
		numbers[i] = n
	}
	return numbers, true
}

func atLeast(found, floor [3]int) bool {
	for i := range found {
		if found[i] != floor[i] {
			return found[i] > floor[i]
		}
	}
	return true
}
