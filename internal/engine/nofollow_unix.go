//go:build unix

package engine

import "syscall"

// oNoFollow makes open fail on a symbolic link. Slot directories are writable
// by the container user, so the host never follows links it finds there.
const oNoFollow = syscall.O_NOFOLLOW
