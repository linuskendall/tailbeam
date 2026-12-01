package transfer

import "os"

// Windows does not let another process remove an open file, so no lock is needed.
func lockPartial(*os.File) error { return nil }
