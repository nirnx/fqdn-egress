package cni

import (
	"context"
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// watch reports changes in a directory: a value on the channel for one or more of them.
// It returns nil when the directory cannot be watched; the caller looks more often then.
//
// On a node that has just joined, the CNI writes its configuration and the kubelet lets
// pods start within seconds of that. The plugin's entry has to be in the file before the
// first of them, so the write is waited for, not looked for now and then.
func watch(ctx context.Context, dir string, log *slog.Logger) <-chan struct{} {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		log.Warn("the CNI configuration directory cannot be watched: it is looked at every second", "error", err)
		return nil
	}
	const mask = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE
	if _, err := unix.InotifyAddWatch(fd, dir, mask); err != nil {
		unix.Close(fd)
		log.Warn("the CNI configuration directory cannot be watched: it is looked at every second", "directory", dir, "error", err)
		return nil
	}
	// Not blocking, so that the runtime waits for it and closing the file ends the read.
	f := os.NewFile(uintptr(fd), "inotify")
	changes := make(chan struct{}, 1)
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				select {
				case changes <- struct{}{}:
				default:
				}
			}
		}
	}()
	return changes
}
