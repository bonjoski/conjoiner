//go:build !windows

package main

import "syscall"

const openNoFollowFlag = syscall.O_NOFOLLOW
