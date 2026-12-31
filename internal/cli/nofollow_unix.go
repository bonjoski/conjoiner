//go:build !windows

package cli

import "syscall"

const openNoFollowFlag = syscall.O_NOFOLLOW
