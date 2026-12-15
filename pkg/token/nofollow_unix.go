//go:build !windows

package token

import "syscall"

const openNoFollowFlag = syscall.O_NOFOLLOW
