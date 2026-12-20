package cni

import (
	"encoding/binary"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// watch reports changes in a directory: a value on the channel for one or more of them,
// until stop is called. The channel is closed when the watch ended by itself: it could
// not be read any more, or the directory was deleted, moved away or unmounted.
//
// On a node that has just joined, the CNI writes its configuration and the kubelet lets
// pods start within seconds of that. The plugin's entry has to be in the file before the
// first of them, so the write is waited for, not looked for now and then.
func watch(dir string) (changes <-chan struct{}, stop func(), err error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, nil, err
	}
	const mask = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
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
			if over(buf[:n]) {
				return
			}
		}
	}()
	var once sync.Once
	return out, func() { once.Do(func() { f.Close() }) }, nil
}

// over reports whether what was read from a watch says that the watch is no more. The
// kernel says so in an event, and reading goes on as if nothing had happened: for ever,
// with nothing to read.
func over(events []byte) bool {
	for len(events) >= unix.SizeofInotifyEvent {
		mask := binary.NativeEndian.Uint32(events[4:8])
		// And when events were lost, one of those may have been among them.
		if mask&(unix.IN_IGNORED|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_UNMOUNT|unix.IN_Q_OVERFLOW) != 0 {
			return true
		}
		size := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(events[12:16]))
		if size > len(events) {
			return false
		}
		events = events[size:]
	}
	return false
}

// exchange has two files of one directory change places, in one step: whoever opens
// either name finds one whole file or the other, and after it the first name leads to
// exactly the file that the second led to at that instant.
func exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}

// renameNew gives a file another name, which must not be taken: it fails with EEXIST if it
// is, and nothing is replaced.
func renameNew(from, to string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
