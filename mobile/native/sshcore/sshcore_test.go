package sshcore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---- in-process test server ----

type testServer struct {
	addr    string
	hostKey ssh.Signer
	mu      sync.Mutex
	term    string
	cols    uint32
	rows    uint32
	resized [2]uint32
	exec    string
}

type serverOpts struct {
	password        string
	clientKey       ssh.PublicKey
	keyboardOnly    bool
	exitStatusOnBye uint32
	execOutput      string
	execStderr      string
	execHang        bool
}

func newServer(t *testing.T, o serverOpts) *testServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{}
	if o.keyboardOnly {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := ask("", "", []string{"Password: "}, []bool{false})
			if err == nil && len(ans) == 1 && ans[0] == o.password {
				return nil, nil
			}
			return nil, errDenied
		}
	} else {
		if o.password != "" {
			cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				if string(p) == o.password {
					return nil, nil
				}
				return nil, errDenied
			}
		}
		if o.clientKey != nil {
			cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
				if string(k.Marshal()) == string(o.clientKey.Marshal()) {
					return nil, nil
				}
				return nil, errDenied
			}
		}
	}
	cfg.AddHostKey(hostKey)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &testServer{addr: ln.Addr().String(), hostKey: hostKey}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg, o)
		}
	}()
	return s
}

type deniedError struct{}

func (deniedError) Error() string { return "denied" }

var errDenied = deniedError{}

func (s *testServer) serve(c net.Conn, cfg *ssh.ServerConfig, o serverOpts) {
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range chReqs {
				switch r.Type {
				case "pty-req":
					termLen := binary.BigEndian.Uint32(r.Payload)
					s.mu.Lock()
					s.term = string(r.Payload[4 : 4+termLen])
					s.cols = binary.BigEndian.Uint32(r.Payload[4+termLen:])
					s.rows = binary.BigEndian.Uint32(r.Payload[8+termLen:])
					s.mu.Unlock()
					r.Reply(true, nil)
				case "window-change":
					s.mu.Lock()
					s.resized = [2]uint32{binary.BigEndian.Uint32(r.Payload), binary.BigEndian.Uint32(r.Payload[4:])}
					s.mu.Unlock()
				case "shell":
					r.Reply(true, nil)
					ch.Write([]byte("welcome\r\n"))
				case "exec":
					cmdLen := binary.BigEndian.Uint32(r.Payload)
					s.mu.Lock()
					s.exec = string(r.Payload[4 : 4+cmdLen])
					s.mu.Unlock()
					r.Reply(true, nil)
					if o.execHang {
						continue
					}
					ch.Write([]byte(o.execOutput))
					ch.Stderr().Write([]byte(o.execStderr))
					ch.SendRequest("exit-status", false, []byte{0, 0, 0, 1})
					ch.Close()
				default:
					r.Reply(false, nil)
				}
			}
		}()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := ch.Read(buf)
				if err != nil {
					return
				}
				in := string(buf[:n])
				if strings.Contains(in, "bye") {
					status := make([]byte, 4)
					binary.BigEndian.PutUint32(status, o.exitStatusOnBye)
					ch.SendRequest("exit-status", false, status)
					ch.Close()
					return
				}
				ch.Write([]byte("echo:" + in))
			}
		}()
	}
}

func (s *testServer) knownKey() string { return keyLine(s.hostKey.PublicKey()) }

func (s *testServer) port() int {
	_, p, _ := net.SplitHostPort(s.addr)
	n := 0
	for _, c := range p {
		n = n*10 + int(c-'0')
	}
	return n
}

// ---- listener ----

type recorder struct {
	mu     sync.Mutex
	data   strings.Builder
	closed chan string
	count  int
}

func newRecorder() *recorder { return &recorder{closed: make(chan string, 4)} }

func (r *recorder) OnData(d []byte) {
	r.mu.Lock()
	r.data.Write(d)
	r.mu.Unlock()
}

func (r *recorder) OnClose(reason string) {
	r.mu.Lock()
	r.count++
	r.mu.Unlock()
	r.closed <- reason
}

func (r *recorder) waitFor(t *testing.T, s string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		got := r.data.String()
		r.mu.Unlock()
		if strings.Contains(got, s) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("output never contained %q; got %q", s, r.data.String())
}

func cfgFor(s *testServer) *Config {
	c := NewConfig()
	c.Host = "127.0.0.1"
	c.Port = s.port()
	c.User = "tester"
	c.KnownHostKey = s.knownKey()
	return c
}

func code(err error) string {
	if err == nil {
		return ""
	}
	return strings.SplitN(err.Error(), "\n", 2)[0]
}

// ---- tests ----

func TestUnknownHostKeyIsReportedWithFingerprint(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	c := cfgFor(s)
	c.KnownHostKey = ""
	c.Password = "pw"
	_, err := Connect(c, newRecorder())
	if code(err) != ErrHostKeyUnknown {
		t.Fatalf("got %v", err)
	}
	parts := strings.Split(err.Error(), "\n")
	if parts[1] != s.knownKey() {
		t.Fatalf("key line %q != %q", parts[1], s.knownKey())
	}
	want, _ := Fingerprint(s.knownKey())
	if parts[2] != want || !strings.HasPrefix(want, "SHA256:") {
		t.Fatalf("fingerprint %q != %q", parts[2], want)
	}
}

func TestChangedHostKeyIsRefused(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	other := newServer(t, serverOpts{password: "pw"})
	c := cfgFor(s)
	c.KnownHostKey = other.knownKey()
	c.Password = "pw"
	if _, err := Connect(c, newRecorder()); code(err) != ErrHostKeyChanged {
		t.Fatalf("got %v", err)
	}
}

func TestPasswordSessionEchoResizeAndExit(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw", exitStatusOnBye: 3})
	c := cfgFor(s)
	c.Password = "pw"
	c.Cols, c.Rows = 120, 40
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	r.waitFor(t, "welcome")
	if err := sess.Write([]byte("ls -la\r")); err != nil {
		t.Fatal(err)
	}
	r.waitFor(t, "echo:ls -la")
	s.mu.Lock()
	if s.term != "xterm-256color" || s.cols != 120 || s.rows != 40 {
		t.Errorf("pty = %s %dx%d", s.term, s.cols, s.rows)
	}
	s.mu.Unlock()
	if err := sess.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		got := s.resized
		s.mu.Unlock()
		if got == [2]uint32{100, 30} {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.resized != [2]uint32{100, 30} {
		t.Errorf("resize = %v", s.resized)
	}
	sess.Write([]byte("bye\r"))
	select {
	case reason := <-r.closed:
		if reason != "exit status 3" {
			t.Errorf("reason %q", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no OnClose")
	}
}

func TestWrongPasswordIsAuthFailed(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	c := cfgFor(s)
	c.Password = "nope"
	if _, err := Connect(c, newRecorder()); code(err) != ErrAuthFailed {
		t.Fatalf("got %v", err)
	}
}

func TestNoCredentialsIsAuthFailed(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	if _, err := Connect(cfgFor(s), newRecorder()); code(err) != ErrAuthFailed {
		t.Fatalf("got %v", err)
	}
}

func TestKeyboardInteractivePassword(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw", keyboardOnly: true})
	c := cfgFor(s)
	c.Password = "pw"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	r.waitFor(t, "welcome")
}

func TestPrivateKeys(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	plain, _ := ssh.MarshalPrivateKey(priv, "")
	encrypted, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("secret phrase"))
	s := newServer(t, serverOpts{clientKey: sshPub})

	c := cfgFor(s)
	c.PrivateKey = string(pem.EncodeToMemory(plain))
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatalf("plain key: %v", err)
	}
	r.waitFor(t, "welcome")
	sess.Close()

	c = cfgFor(s)
	c.PrivateKey = string(pem.EncodeToMemory(encrypted))
	if _, err := Connect(c, newRecorder()); code(err) != ErrPassphraseNeeded {
		t.Fatalf("encrypted, no passphrase: %v", err)
	}
	c.Passphrase = "wrong"
	if _, err := Connect(c, newRecorder()); code(err) != ErrPassphraseNeeded {
		t.Fatalf("encrypted, wrong passphrase: %v", err)
	}
	c.Passphrase = "secret phrase"
	r = newRecorder()
	sess, err = Connect(c, r)
	if err != nil {
		t.Fatalf("encrypted, right passphrase: %v", err)
	}
	r.waitFor(t, "welcome")
	sess.Close()

	c = cfgFor(s)
	c.PrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----"
	if _, err := Connect(c, newRecorder()); code(err) != ErrBadKey {
		t.Fatalf("bad key: %v", err)
	}

	// key rejected by server -> auth failed
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherPem, _ := ssh.MarshalPrivateKey(other, "")
	c = cfgFor(s)
	c.PrivateKey = string(pem.EncodeToMemory(otherPem))
	if _, err := Connect(c, newRecorder()); code(err) != ErrAuthFailed {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestCloseNotifiesOnce(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	c := cfgFor(s)
	c.Password = "pw"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	r.waitFor(t, "welcome")
	sess.Close()
	sess.Close()
	select {
	case <-r.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("no OnClose")
	}
	time.Sleep(100 * time.Millisecond)
	if r.count != 1 {
		t.Fatalf("OnClose called %d times", r.count)
	}
	if err := sess.Write([]byte("x")); err == nil {
		t.Fatal("write after close should fail")
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().(*net.TCPAddr)
	ln.Close()
	c := NewConfig()
	c.Host, c.Port, c.Password = "127.0.0.1", addr.Port, "x"
	if _, err := Connect(c, newRecorder()); code(err) != ErrConnect {
		t.Fatalf("got %v", err)
	}
}

func TestLargeOutputArrivesInOrder(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw"})
	c := cfgFor(s)
	c.Password = "pw"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	r.waitFor(t, "welcome")
	for i := 0; i < 200; i++ {
		sess.Write([]byte(strings.Repeat("x", 500) + "|"))
	}
	sess.Write([]byte("END"))
	r.waitFor(t, "END")
	if got := strings.Count(r.data.String(), "|"); got != 200 {
		t.Fatalf("got %d chunks", got)
	}
}

func TestPuTTYKeys(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, name := range []string{"v2-rsa-plain.ppk", "v3-rsa-plain.ppk"} {
		if msg := KeyCheck(read(name), ""); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
	for _, name := range []string{"v2-ed25519-testkey.ppk", "v3-rsa-testkey.ppk"} {
		if got := code(errors.New(KeyCheck(read(name), ""))); got != ErrPassphraseNeeded {
			t.Errorf("%s without passphrase: %q", name, got)
		}
		if msg := KeyCheck(read(name), "wrong"); !strings.HasPrefix(msg, ErrPassphraseNeeded) || !strings.Contains(msg, "wrong passphrase") {
			t.Errorf("%s wrong passphrase: %q", name, msg)
		}
		if msg := KeyCheck(read(name), "testkey"); msg != "" {
			t.Errorf("%s right passphrase: %s", name, msg)
		}
	}
	// a crafted v3 file asking for 4 GiB of Argon2 memory is refused before deriving
	evil := strings.Replace(read("v3-rsa-testkey.ppk"), "Argon2-Memory: 8192", "Argon2-Memory: 4194304", 1)
	if msg := KeyCheck(evil, "testkey"); !strings.HasPrefix(msg, ErrBadKey) {
		t.Errorf("huge argon2 memory: %q", msg)
	}
	if msg := KeyCheck("PuTTY-User-Key-File-2: ssh-rsa\ngarbage", ""); !strings.HasPrefix(msg, ErrBadKey) {
		t.Errorf("garbage ppk: %q", msg)
	}
}

func TestPuTTYKeyLogsIn(t *testing.T) {
	b, _ := os.ReadFile("testdata/v2-ed25519-testkey.ppk")
	signer, err := ParseSigner(string(b), "testkey")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, serverOpts{clientKey: signer.PublicKey()})
	c := cfgFor(s)
	c.PrivateKey, c.Passphrase = string(b), "testkey"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	r.waitFor(t, "welcome")
}

func TestPassphraseGivenForPlainKeyStillWorks(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	plain, _ := ssh.MarshalPrivateKey(priv, "")
	if msg := KeyCheck(string(pem.EncodeToMemory(plain)), "unneeded"); msg != "" {
		t.Fatal(msg)
	}
}

func TestRunProbeUsesItsOwnChannel(t *testing.T) {
	s := newServer(t, serverOpts{
		password:   "pw",
		execOutput: "NAME=\"Ubuntu\"\nID=ubuntu\n",
		execStderr: "cat: /x: No such file\n",
	})
	c := cfgFor(s)
	c.Password = "pw"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	r.waitFor(t, "welcome")
	out, err := sess.RunProbe("cat /etc/os-release", 4096, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ID=ubuntu") || !strings.Contains(out, "No such file") {
		t.Errorf("output %q", out)
	}
	s.mu.Lock()
	if s.exec != "cat /etc/os-release" {
		t.Errorf("exec %q", s.exec)
	}
	s.mu.Unlock()
	// The interactive shell is untouched and still works
	r.mu.Lock()
	shellOut := r.data.String()
	r.mu.Unlock()
	if strings.Contains(shellOut, "ubuntu") {
		t.Errorf("probe output leaked into the terminal: %q", shellOut)
	}
	if err := sess.Write([]byte("still here\r")); err != nil {
		t.Fatal(err)
	}
	r.waitFor(t, "echo:still here")
}

func TestRunProbeCapsOutputAndTimesOut(t *testing.T) {
	s := newServer(t, serverOpts{password: "pw", execOutput: strings.Repeat("x", 10000)})
	c := cfgFor(s)
	c.Password = "pw"
	r := newRecorder()
	sess, err := Connect(c, r)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	out, _ := sess.RunProbe("big", 100, 5000)
	if len(out) != 100 {
		t.Errorf("len %d", len(out))
	}

	hang := newServer(t, serverOpts{password: "pw", execHang: true})
	c2 := cfgFor(hang)
	c2.Password = "pw"
	sess2, err := Connect(c2, newRecorder())
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()
	start := time.Now()
	out, err = sess2.RunProbe("never", 100, 300)
	if err != nil || out != "" {
		t.Errorf("out %q err %v", out, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("timeout took %v", d)
	}

	sess2.Close()
	if _, err := sess2.RunProbe("after close", 100, 300); err == nil {
		t.Error("expected an error after close")
	}
}
