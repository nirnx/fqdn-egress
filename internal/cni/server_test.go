package cni

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// serving starts an agent's side in a new directory and returns the directory and what
// stops it and waits for it.
func serving(t *testing.T, h Handler) (dir string, stop func()) {
	t.Helper()
	dir = t.TempDir()
	ln, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Serve(ctx, ln, h, quiet()); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return dir, stop
}

func ask(t *testing.T, dir string, wait time.Duration, req Request) (Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	req.WaitMillis = wait.Milliseconds()
	return Ask(ctx, filepath.Join(dir, SocketFile), req)
}

func TestAskAndAnswer(t *testing.T) {
	var got Request
	dir, _ := serving(t, func(_ context.Context, req Request) Response {
		got = req
		return Response{Result: Covered, Names: 3}
	})
	if info, err := os.Stat(filepath.Join(dir, SocketFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the socket: %v, mode %v", err, info.Mode().Perm())
	}
	resp, err := ask(t, dir, 5*time.Second, Request{Namespace: "shop", Name: "web-1", UID: "u1", Interface: "eni0123456789a", Address: "10.0.3.7", Sandbox: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Result != Covered || resp.Names != 3 {
		t.Errorf("answer %+v", resp)
	}
	if got.Version != Version || got.Namespace != "shop" || got.Name != "web-1" || got.UID != "u1" || got.Interface != "eni0123456789a" || got.Address != "10.0.3.7" || got.Sandbox != "abc" {
		t.Errorf("the agent was asked %+v", got)
	}

	// An agent that starts takes the place of the socket an earlier one left.
	ln, err := Listen(dir)
	if err != nil {
		t.Fatalf("a second agent in the same directory: %v", err)
	}
	ln.Close()
}

// The agent's answer leaves before the plugin stops waiting for it: the plugin hears why
// the pod is not ready, not only that nobody said so.
func TestTheAnswerIsInTime(t *testing.T) {
	dir, _ := serving(t, func(ctx context.Context, _ Request) Response {
		<-ctx.Done()
		return Response{Result: Unknown, Message: "the interface never came"}
	})
	// The plugin stops waiting after its two seconds: an answer it has is one that came
	// before that.
	began := time.Now()
	resp, err := ask(t, dir, 2*time.Second, Request{Namespace: "shop", Name: "web-1"})
	if err != nil {
		t.Fatalf("no answer in time: %v", err)
	}
	if resp.Result != Unknown || resp.Message != "the interface never came" {
		t.Errorf("answer %+v", resp)
	}
	if took := time.Since(began); took < time.Second {
		t.Errorf("gave up after %s of the two seconds the plugin waits", took)
	}
}

// An agent that is stopping says nothing about what it could not finish: the plugin finds
// the connection closed, and asks the agent that comes next.
func TestAnAgentThatStopsSaysNothing(t *testing.T) {
	asked := make(chan struct{})
	dir, stop := serving(t, func(ctx context.Context, _ Request) Response {
		close(asked)
		<-ctx.Done()
		return Response{Result: Unknown, Message: "stopped before the pod was looked at"}
	})
	type result struct {
		resp Response
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := ask(t, dir, 30*time.Second, Request{Namespace: "shop", Name: "web-1"})
		got <- result{resp, err}
	}()
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the question did not arrive")
	}
	stop()
	select {
	case r := <-got:
		if r.err == nil {
			t.Errorf("an agent that stopped answered %+v: the plugin takes that for the last word", r.resp)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the plugin goes on waiting for an agent that stopped")
	}
}

func TestNobodyWaitsForTheAnswer(t *testing.T) {
	gone := make(chan time.Duration, 1)
	dir, _ := serving(t, func(ctx context.Context, _ Request) Response {
		began := time.Now()
		<-ctx.Done()
		gone <- time.Since(began)
		return Response{Result: Unknown}
	})
	// A plugin that gives up, or is killed, long before the time it said it would wait.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := Ask(ctx, filepath.Join(dir, SocketFile), Request{Namespace: "shop", Name: "web-1", WaitMillis: 60000}); err == nil {
		t.Fatal("an answer from a handler that never gives one")
	}
	conn, err := net.Dial("unix", filepath.Join(dir, SocketFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(`{"version":1,"namespace":"shop","name":"web-2","waitMillis":60000}` + "\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	for i := 0; i < 2; i++ {
		select {
		case after := <-gone:
			if after > 5*time.Second {
				t.Errorf("worked for %s on a question nobody waits for", after)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the agent goes on working on a question nobody waits for")
		}
	}
}

func TestServeWaitsForWhatItAnswers(t *testing.T) {
	var answering, answered atomic.Bool
	dir, stop := serving(t, func(ctx context.Context, _ Request) Response {
		answering.Store(true)
		<-ctx.Done()
		time.Sleep(200 * time.Millisecond) // still at the maps
		answered.Store(true)
		return Response{Result: Unknown}
	})
	go func() { _, _ = ask(t, dir, 30*time.Second, Request{Namespace: "shop", Name: "web-1"}) }()
	for deadline := time.Now().Add(10 * time.Second); !answering.Load(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the question did not arrive")
		}
	}
	stop()
	if !answered.Load() {
		t.Error("Serve returned while a question was still being answered")
	}
	if _, err := ask(t, dir, time.Second, Request{Namespace: "shop", Name: "web-1"}); err == nil {
		t.Error("a stopped agent answered")
	}
}

func TestWhatIsNoQuestion(t *testing.T) {
	asked := 0
	dir, _ := serving(t, func(context.Context, Request) Response { asked++; return Response{Result: Nothing} })
	resp, err := ask(t, dir, time.Second, Request{Name: "web-1"})
	if err != nil || resp.Result != Unknown || asked != 0 {
		t.Errorf("a question without a namespace: %+v, %v, handler called %d times", resp, err, asked)
	}
	conn, err := net.Dial("unix", filepath.Join(dir, SocketFile))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("not a question\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := conn.Read(make([]byte, 16)); n != 0 {
		t.Error("an answer to something that is no question")
	}
	if _, err := ask(t, t.TempDir(), time.Second, Request{Namespace: "shop", Name: "web-1"}); err == nil {
		t.Error("an answer where no agent listens")
	}
}

func TestAnAnswerThePluginDoesNotKnow(t *testing.T) {
	dir, _ := serving(t, func(context.Context, Request) Response { return Response{Result: "maybe"} })
	if _, err := ask(t, dir, time.Second, Request{Namespace: "shop", Name: "web-1"}); err == nil || !strings.Contains(err.Error(), "maybe") {
		t.Errorf("error %v", err)
	}
}

// An agent that listens has given a sign of life first: a plugin that finds the socket and
// goes by an old sign would give the agent a second where it is owed the whole timeout.
func TestListeningIsASignOfLife(t *testing.T) {
	dir := t.TempDir()
	alive := filepath.Join(dir, AliveFile)
	if err := Touch(alive); err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-time.Hour)
	if err := os.Chtimes(alive, long, long); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !Alive(alive, time.Minute) {
		t.Error("an agent listens and its sign of life is an hour old")
	}
}

func TestSignOfLife(t *testing.T) {
	path := filepath.Join(t.TempDir(), AliveFile)
	if Alive(path, time.Hour) {
		t.Error("alive with no sign of it")
	}
	long := time.Now().Add(-time.Hour)
	// backdate sets the file's time back once the file is there.
	backdate := func() {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); os.Chtimes(path, long, long) != nil; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("a running agent leaves no sign of life")
			}
		}
	}
	alive := func(what string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !Alive(path, time.Minute); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}

	// While it runs, the file's time is brought to now again and again.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Beat(ctx, path, 20*time.Millisecond, quiet()); close(done) }()
	backdate()
	alive("a running agent does not count as alive")
	cancel()
	<-done

	// And once more as it stops: the plugin waits for the agent that comes next. Here
	// nothing else brings the time to now after the first beat.
	backdate()
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { Beat(ctx, path, time.Hour, quiet()); close(done) }()
	alive("an agent that has just started does not count as alive")
	backdate()
	if Alive(path, time.Minute) {
		t.Fatal("an agent that showed no sign of life for an hour counts as alive")
	}
	cancel()
	<-done
	if !Alive(path, time.Minute) {
		t.Error("an agent that has just stopped counts as long gone")
	}
}

func TestNotes(t *testing.T) {
	path := filepath.Join(t.TempDir(), MissedFile)
	var notes []Missed
	take := func(m []Missed) { notes = append(notes, m...) }
	if err := Drain(path, take); err != nil || notes != nil {
		t.Errorf("with no notes: %v, %v", notes, err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, name := range []string{"web-1", "web-2"} {
		if err := Note(path, Missed{Time: at, Namespace: "shop", Name: name, UID: "u-" + name, Reason: "nobody answered"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := Drain(path, take); err != nil || len(notes) != 2 {
		t.Fatalf("notes %v, %v", notes, err)
	}
	if n := notes[1]; n.Name != "web-2" || n.Namespace != "shop" || n.UID != "u-web-2" || n.Reason != "nobody answered" || !n.Time.Equal(at) {
		t.Errorf("a note came back as %+v", n)
	}
	if err := Drain(path, take); err != nil || len(notes) != 2 {
		t.Errorf("notes were read twice: %v, %v", notes, err)
	}
	// Nobody reads them: the plugin stops writing.
	if err := os.WriteFile(path, make([]byte, maxMissed+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Note(path, Missed{Name: "web-3"}); err == nil {
		t.Error("a note was added to a file nobody has read for long")
	}
}

// Plugins of many pods leave notes while the agent reads them: every note is read, and
// once.
func TestNotesAreNeitherLostNorDoubled(t *testing.T) {
	path := filepath.Join(t.TempDir(), MissedFile)
	const writers, each = 8, 50
	var (
		mu   sync.Mutex
		seen = map[string]int{}
	)
	take := func(notes []Missed) {
		mu.Lock()
		defer mu.Unlock()
		for _, n := range notes {
			seen[n.Name]++
		}
	}
	stop, drained := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drained)
		for {
			if err := Drain(path, take); err != nil {
				t.Error(err)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	var writing sync.WaitGroup
	for w := 0; w < writers; w++ {
		writing.Add(1)
		go func() {
			defer writing.Done()
			for i := 0; i < each; i++ {
				// A plugin does not wait long for the lock, and with this many at it one
				// may not get it in time: its note is not left then, and here it tries
				// again. What counts is that a note that was left is read, and once.
				note := Missed{Namespace: "shop", Name: fmt.Sprintf("web-%d-%d", w, i), Reason: "nobody answered"}
				for tries := 0; Note(path, note) != nil; tries++ {
					if tries == 100 {
						t.Errorf("the note for %s could not be left", note.Name)
						break
					}
				}
			}
		}()
	}
	writing.Wait()
	close(stop)
	<-drained
	if err := Drain(path, take); err != nil {
		t.Fatal(err)
	}
	if len(seen) != writers*each {
		t.Errorf("%d of %d notes were read", len(seen), writers*each)
	}
	for name, times := range seen {
		if times != 1 {
			t.Errorf("%s was read %d times", name, times)
		}
	}
}

// What holds the notes' lock may be a process that is going nowhere. Neither the plugin,
// which holds a pod's start, nor the agent waits for it for long.
func TestNotesDoNotWaitForALockForEver(t *testing.T) {
	path := filepath.Join(t.TempDir(), MissedFile)
	if err := Note(path, Missed{Namespace: "shop", Name: "web-1", Reason: "nobody answered"}); err != nil {
		t.Fatal(err)
	}
	holder, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	// The plugin gives up after a tenth of a second, the agent after one: ten times that
	// is no longer either's patience.
	began := time.Now()
	if err := Note(path, Missed{Namespace: "shop", Name: "web-2", Reason: "nobody answered"}); err == nil {
		t.Error("a note was written past the lock")
	}
	if took := time.Since(began); took > 10*notePatience {
		t.Errorf("the plugin waited %s for the lock", took)
	}
	began = time.Now()
	if err := Drain(path, func([]Missed) { t.Error("notes were read past the lock") }); err == nil {
		t.Error("the notes were cleared past the lock")
	}
	if took := time.Since(began); took > 10*drainPatience {
		t.Errorf("the agent waited %s for the lock", took)
	}
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	var notes []Missed
	if err := Drain(path, func(m []Missed) { notes = m }); err != nil || len(notes) != 1 || notes[0].Name != "web-1" {
		t.Errorf("once the lock is free: %+v, %v", notes, err)
	}
}

// What is no note in the file of notes (something else wrote there, or a line was cut
// short) is passed over, however long it is: the notes before it and after it are taken,
// and the file is cleared.
func TestWhatIsNoNoteIsPassedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), MissedFile)
	note := func(name string) {
		t.Helper()
		if err := Note(path, Missed{Namespace: "shop", Name: name, Reason: "nobody answered"}); err != nil {
			t.Fatal(err)
		}
	}
	scribble := func(s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	note("web-1")
	scribble(strings.Repeat("x", 100<<10) + "\n")
	note("web-2")
	scribble("{\"name\": \n")
	note("web-3")
	scribble(strings.Repeat("y", 70<<10))
	var names []string
	take := func(notes []Missed) {
		for _, n := range notes {
			names = append(names, n.Name)
		}
	}
	if err := Drain(path, take); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names, " "); got != "web-1 web-2 web-3" {
		t.Errorf("the notes taken are %q", got)
	}
	if st, err := os.Stat(path); err != nil || st.Size() != 0 {
		t.Errorf("the file was not cleared: %v, %v", st, err)
	}
	note("web-4")
	if err := Drain(path, take); err != nil || len(names) != 4 || names[3] != "web-4" {
		t.Errorf("after that: %q, %v", names, err)
	}
	// A note that was cut short before its end does not swallow the one after it.
	note("web-5")
	scribble(`{"namespace": "shop", "name": "web-6", "rea`)
	note("web-7")
	if err := Drain(path, take); err != nil || strings.Join(names[4:], " ") != "web-5 web-7" {
		t.Errorf("after a note that was cut short: %q, %v", names, err)
	}
}
