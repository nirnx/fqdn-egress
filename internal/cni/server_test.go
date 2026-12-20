package cni

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	// Whoever listens has shown a sign of life: the plugin asks nobody who has shown none.
	if !Alive(filepath.Join(dir, AliveFile), time.Minute) {
		t.Error("an agent listens and has left no sign of life")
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

func TestSignOfLife(t *testing.T) {
	path := filepath.Join(t.TempDir(), AliveFile)
	if Alive(path, time.Hour) {
		t.Error("alive with no sign of it")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Beat(ctx, path, 20*time.Millisecond, quiet()); close(done) }()
	// The file's time is set back, and a running agent brings it to now again.
	long := time.Now().Add(-time.Hour)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if err := os.Chtimes(path, long, long); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a running agent leaves no sign of life")
		}
	}
	for deadline := time.Now().Add(10 * time.Second); !Alive(path, time.Minute); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a running agent does not count as alive")
		}
	}
	// As it stops it says once more that it was there: the plugin waits for the next one.
	cancel()
	<-done
	if err := os.Chtimes(path, long, long); err != nil {
		t.Fatal(err)
	}
	if Alive(path, time.Minute) {
		t.Error("an agent that stopped an hour ago still counts as alive")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	Beat(ctx, path, time.Hour, quiet())
	if !Alive(path, time.Minute) {
		t.Error("an agent that has just stopped counts as long gone")
	}
}

func TestNotes(t *testing.T) {
	path := filepath.Join(t.TempDir(), MissedFile)
	if notes, err := Drain(path); err != nil || notes != nil {
		t.Errorf("with no notes: %v, %v", notes, err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, name := range []string{"web-1", "web-2"} {
		if err := Note(path, Missed{Time: at, Namespace: "shop", Name: name, UID: "u-" + name, Reason: "nobody answered"}); err != nil {
			t.Fatal(err)
		}
	}
	notes, err := Drain(path)
	if err != nil || len(notes) != 2 {
		t.Fatalf("notes %v, %v", notes, err)
	}
	if n := notes[1]; n.Name != "web-2" || n.Namespace != "shop" || n.UID != "u-web-2" || n.Reason != "nobody answered" || !n.Time.Equal(at) {
		t.Errorf("a note came back as %+v", n)
	}
	if notes, _ := Drain(path); len(notes) != 0 {
		t.Errorf("%d notes were read twice", len(notes))
	}
	// Notes an agent took and did not get to read, because it stopped: the next one
	// reads them, before the ones since.
	if err := Note(path, Missed{Time: at, Namespace: "shop", Name: "web-4", Reason: "nobody answered"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".read"); err != nil {
		t.Fatal(err)
	}
	if err := Note(path, Missed{Time: at, Namespace: "shop", Name: "web-5", Reason: "nobody answered"}); err != nil {
		t.Fatal(err)
	}
	if notes, err := Drain(path); err != nil || len(notes) != 2 || notes[0].Name != "web-4" || notes[1].Name != "web-5" {
		t.Errorf("notes %+v, %v", notes, err)
	}
	// A plugin that had the notes open when they were taken finishes its line.
	if err := Note(path, Missed{Time: at, Namespace: "shop", Name: "web-6", Reason: "nobody answered"}); err != nil {
		t.Fatal(err)
	}
	late, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer late.Close()
		time.Sleep(settle / 2)
		_, _ = late.WriteString(`{"time":"2026-01-02T03:04:05Z","namespace":"shop","name":"web-7","reason":"nobody answered"}` + "\n")
	}()
	if notes, err := Drain(path); err != nil || len(notes) != 2 || notes[1].Name != "web-7" {
		t.Errorf("notes %+v, %v", notes, err)
	}
	// Nobody reads them: the plugin stops writing.
	if err := os.WriteFile(path, make([]byte, maxMissed+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Note(path, Missed{Name: "web-3"}); err == nil {
		t.Error("a note was added to a file nobody has read for long")
	}
}
