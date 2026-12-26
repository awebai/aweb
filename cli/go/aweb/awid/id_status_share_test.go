package awid

// forgetSharedIDStatus empties this process's shared status cache, for a
// test that counts the reads made under a share.
func forgetSharedIDStatus() {
	idStatusShared.mu.Lock()
	defer idStatusShared.mu.Unlock()
	idStatusShared.entries, idStatusShared.inflight, idStatusShared.ended = nil, nil, nil
}
