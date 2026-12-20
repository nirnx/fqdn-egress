package cni

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// watch reports changes in a directory: a value on the channel for one or more of them,
// until stop is called. The channel is closed when the watch ended by itself.
//
// On a node that has just joined, the CNI writes its configuration and the kubelet lets
// pods start within seconds of that. The plugin's entry has to be in the file before the
// first of them, so the write is waited for, not looked for now and then.
func watch(dir string) (changes <-chan struct{}, stop func(), err error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, nil, err
	}
	const mask = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE
	if _, err := unix.InotifyAddWatch(fd, dir, mask); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	// Not blocking, so that the runtime waits for it and closing the file ends the read.
	f := os.NewFile(uintptr(fd), "inotify")
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	var once sync.Once
	return out, func() { once.Do(func() { f.Close() }) }, nil
}

// exchange has two files of one directory change places, in one step: whoever opens
// either name finds one whole file or the other, and after it the first name leads to
// exactly the file that the second led to at that instant.
func exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
