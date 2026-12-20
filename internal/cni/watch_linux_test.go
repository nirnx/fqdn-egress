package cni

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// What the kernel says about a watch that is no more, or about events it could not keep,
// ends the watch here: after either there is no telling what the directory holds from the
// events that follow, if any follow at all.
func TestWhatEndsAWatch(t *testing.T) {
	event := func(mask uint32, name string) []byte {
		// Names come padded with zeros, to a length the kernel chooses.
		padded := make([]byte, (len(name)+16)/16*16)
		copy(padded, name)
		if name == "" {
			padded = nil
		}
		b := make([]byte, unix.SizeofInotifyEvent, unix.SizeofInotifyEvent+len(padded))
		binary.NativeEndian.PutUint32(b[4:8], mask)
		binary.NativeEndian.PutUint32(b[12:16], uint32(len(padded)))
		return append(b, padded...)
	}
	join := func(events ...[]byte) []byte {
		var all []byte
		for _, e := range events {
			all = append(all, e...)
		}
		return all
	}
	for name, tc := range map[string]struct {
		read []byte
		over bool
	}{
		"a file was written":        {event(unix.IN_CLOSE_WRITE, "10-aws.conflist"), false},
		"files came and went":       {join(event(unix.IN_CREATE, "a"), event(unix.IN_MOVED_TO, "10-aws.conflist"), event(unix.IN_DELETE, "a")), false},
		"the directory was deleted": {join(event(unix.IN_CREATE, "a"), event(unix.IN_DELETE_SELF, "")), true},
		"the directory was moved":   {event(unix.IN_MOVE_SELF, ""), true},
		"the watch was taken away":  {join(event(unix.IN_DELETE, "10-aws.conflist"), event(unix.IN_IGNORED, "")), true},
		"its file system went":      {event(unix.IN_UNMOUNT, ""), true},
		"events were lost":          {join(event(unix.IN_CREATE, "a"), event(unix.IN_Q_OVERFLOW, "")), true},
		"nothing":                   {nil, false},
		"half an event":             {event(unix.IN_CREATE, "a")[:10], false},
		"an event without its name": {event(unix.IN_CREATE, "10-aws.conflist")[:unix.SizeofInotifyEvent+4], false},
	} {
		if got := over(tc.read); got != tc.over {
			t.Errorf("%s: over %v, want %v", name, got, tc.over)
		}
	}
}
