package standingwake

import "errors"

// errNoReplaceUnsupported reports that no rename refusing an existing
// destination is available. Initialization then refuses: a plain rename
// replaces an empty destination directory, so it is never a fallback.
var errNoReplaceUnsupported = errors.New("no-replace rename unsupported")

// noReplaceRename moves oldpath to newpath only if newpath does not exist.
// It returns an error satisfying errors.Is(err, fs.ErrExist) when newpath
// exists, including as an empty directory.
var noReplaceRename = platformNoReplaceRename
