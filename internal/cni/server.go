package cni

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Handler answers one question. It returns before ctx ends, with Unknown if it has to.
type Handler func(ctx context.Context, req Request) Response

// Listen makes the agent's socket in dir. One agent runs on a node, so a socket that is
// already there is an earlier agent's and is replaced.
func Listen(dir string) (net.Listener, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// The sign of life before the socket: a plugin that finds somebody to ask must not have
	// chosen how long it waits by a sign of life from before. If it cannot be given, Beat
	// says so.
	_ = Touch(filepath.Join(dir, AliveFile))
	path := filepath.Join(dir, SocketFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// The plugin runs as root on the host; nobody else has anything to ask.
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

const (
	// A plugin sends its question at once.
	readTimeout = 2 * time.Second
	// The longest a question is worked on, whatever the plugin says it waits.
	maxWait = 2 * time.Minute
	// The answer leaves this long before the plugin stops waiting for it.
	margin = 200 * time.Millisecond
)

// Serve answers questions on ln until ctx ends, and returns when no question is being
// answered any more: a handler touches the programs' maps.
func Serve(ctx context.Context, ln net.Listener, h Handler, log *slog.Logger) {
	var handlers sync.WaitGroup
	defer handlers.Wait()
	closed := make(chan struct{})
	defer close(closed)
	go func() {
		select {
		case <-ctx.Done():
			ln.Close()
		case <-closed:
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warn("accepting a connection of the CNI plugin", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			defer conn.Close()
			answer(ctx, conn, h, log)
		}()
	}
}

func answer(running context.Context, conn net.Conn, h Handler, log *slog.Logger) {
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	in := bufio.NewReader(io.LimitReader(conn, maxMessage))
	line, err := in.ReadBytes('\n')
	if err != nil {
		log.Debug("reading a question of the CNI plugin", "error", err)
		return
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		log.Warn("a question of the CNI plugin that cannot be read", "error", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	wait := min(time.Duration(req.WaitMillis)*time.Millisecond, maxWait)
	if wait > 2*margin {
		wait -= margin
	}
	ctx, cancel := context.WithTimeout(running, max(wait, 0))
	defer cancel()
	// A plugin sends nothing more: its connection can be read only when it is gone, and
	// then nobody waits for the answer.
	go func() {
		var one [1]byte
		if _, err := conn.Read(one[:]); err != nil {
			cancel()
		}
	}()

	var resp Response
	if req.Namespace == "" || req.Name == "" {
		resp = Response{Result: Unknown, Message: "the question names no pod"}
	} else {
		resp = h(ctx, req)
	}
	// An agent that is stopping says nothing: what it could not finish, the next agent
	// may. The plugin finds the connection closed and asks again, for as long as it waits.
	if running.Err() != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(readTimeout))
	if err := json.NewEncoder(conn).Encode(resp); err != nil {
		log.Debug("answering the CNI plugin", "pod", req.Namespace+"/"+req.Name, "error", err)
	}
}

// Beat keeps a file's time at now for as long as the agent runs, and once more as it
// stops. The plugin reads it when the agent does not answer: an agent that was there a
// moment ago is on its way back and worth waiting for, one that has been gone for long is
// not.
func Beat(ctx context.Context, path string, every time.Duration, log *slog.Logger) {
	touch := func() {
		if err := Touch(path); err != nil {
			log.Warn("the CNI plugin cannot be told that the agent runs", "file", path, "error", err)
		}
	}
	touch()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			touch()
			return
		case <-ticker.C:
			touch()
		}
	}
}

// Touch sets a file's time to now, and makes the file if there is none.
func Touch(path string) error {
	now := time.Now()
	err := os.Chtimes(path, now, now)
	if errors.Is(err, os.ErrNotExist) {
		var f *os.File
		if f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			err = f.Close()
		}
	}
	return err
}

// Alive reports whether the agent has run within the given time, by the file Beat keeps.
func Alive(path string, within time.Duration) bool {
	st, err := os.Stat(path)
	return err == nil && time.Since(st.ModTime()) < within
}

// Missed is a pod that started without the agent's word: the plugin let it through
// because the agent did not answer, or could not say.
type Missed struct {
	Time      time.Time `json:"time"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       string    `json:"uid,omitempty"`
	Reason    string    `json:"reason"`
}

// The plugin stops taking notes at this size: nobody has read them for a long time.
const maxMissed = 256 << 10

// locked takes a file's lock for the time of a note: the plugin writes one with it held, and
// the agent reads the notes and clears them with it held, so a note is in the file before
// that or after it, whole. Neither side waits long for the other, and the plugin least: it
// holds a pod's start, and what holds the lock may be a process that is going nowhere.
func locked(f *os.File, patience time.Duration) error {
	deadline := time.Now().Add(patience)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("locking %s: %w", f.Name(), err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// How long the plugin and the agent wait for the notes' lock.
const (
	notePatience  = 100 * time.Millisecond
	drainPatience = time.Second
)

// Note leaves a line for the agent about a pod that started without its word. The plugin
// has no other place to say so: what it prints is read only when it fails. A note that
// cannot be left is not: the pod starts all the same.
func Note(path string, m Missed) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := locked(f, notePatience); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil || st.Size() >= maxMissed {
		return fmt.Errorf("%s is full, or cannot be looked at: %v", path, err)
	}
	// A note that was cut short before its end would swallow this one: it gets its end.
	if last := make([]byte, 1); st.Size() > 0 {
		if _, err := f.ReadAt(last, st.Size()-1); err == nil && last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// Drain hands take the notes the plugin left, and clears them once take has returned: a
// note is taken at least once, and twice only if the agent stopped in between or the file
// could not be cleared. A line that is no note is passed over and cleared with the rest.
func Drain(path string, take func([]Missed)) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := locked(f, drainPatience); err != nil {
		return err
	}
	var notes []Missed
	lines := bufio.NewReader(io.LimitReader(f, 2*maxMissed))
	for {
		line, err := lines.ReadBytes('\n')
		var m Missed
		if json.Unmarshal(line, &m) == nil && m.Name != "" {
			notes = append(notes, m)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			// Nothing is taken and nothing cleared: the next time finds all of it.
			return err
		}
	}
	if len(notes) > 0 {
		take(notes)
	}
	return f.Truncate(0)
}
