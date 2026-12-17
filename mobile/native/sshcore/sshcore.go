// Package sshcore is the SSH engine of Tabby mobile. It is compiled with
// gomobile into an Android .aar and an iOS .xcframework, so both phones run
// the same code and connect directly from the device.
//
// The exported API only uses types gomobile can bridge (string, int, bool,
// []byte, interfaces, struct pointers).
package sshcore

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kayrus/putty"
	"golang.org/x/crypto/ssh"
)

// Error codes at the start of an error message, followed by "\n" and details.
// The app parses them to decide which prompt to show.
const (
	// ErrHostKeyUnknown: first connection; details are "<key line>\n<SHA256 fingerprint>".
	ErrHostKeyUnknown = "HOSTKEY_UNKNOWN"
	// ErrHostKeyChanged: the server key differs from the trusted one; same details.
	ErrHostKeyChanged = "HOSTKEY_CHANGED"
	// ErrPassphraseNeeded: the private key is encrypted and no (or a wrong) passphrase was given.
	ErrPassphraseNeeded = "PASSPHRASE_NEEDED"
	// ErrAuthFailed: the server rejected every credential.
	ErrAuthFailed = "AUTH_FAILED"
	// ErrBadKey: the private key text could not be parsed.
	ErrBadKey = "BAD_KEY"
	// ErrConnect: network / protocol failure.
	ErrConnect = "CONNECT_FAILED"
)

const (
	dialTimeout       = 15 * time.Second
	keepAliveInterval = 30 * time.Second
	keepAliveMaxMiss  = 3
	readBufferSize    = 32 * 1024
)

// Config describes one connection. Create it with NewConfig.
type Config struct {
	Host string
	Port int
	User string
	// Password is used for "password" and "keyboard-interactive" auth. Optional.
	Password string
	// PrivateKey in PEM / OpenSSH format. Optional.
	PrivateKey string
	// Passphrase for an encrypted PrivateKey. Optional.
	Passphrase string
	// KnownHostKey is the trusted server key in authorized_keys format
	// ("ssh-ed25519 AAAA..."). Empty means "not trusted yet": Connect then
	// fails with ErrHostKeyUnknown so the user can confirm the fingerprint.
	KnownHostKey string
	Term         string
	Cols         int
	Rows         int
}

// NewConfig returns a Config with defaults.
func NewConfig() *Config {
	return &Config{Port: 22, Term: "xterm-256color", Cols: 80, Rows: 24}
}

// Listener receives terminal output and the end of the session.
// Calls are serialized: OnData is never called concurrently, and OnClose is
// called exactly once, after the last OnData.
type Listener interface {
	OnData(data []byte)
	OnClose(reason string)
}

// Session is an open interactive shell.
type Session struct {
	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser

	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

func codeError(code, detail string) error {
	if detail == "" {
		return errors.New(code)
	}
	return errors.New(code + "\n" + detail)
}

// Fingerprint returns the OpenSSH-style SHA256 fingerprint of a key line.
func Fingerprint(keyLine string) (string, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
	if err != nil {
		return "", err
	}
	return fingerprint(key), nil
}

func fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func keyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// hostKeyAlgorithms prefers the algorithms of the already trusted key, so the
// server presents that same key instead of another one it also has.
func hostKeyAlgorithms(known ssh.PublicKey) []string {
	algos := ssh.SupportedAlgorithms().HostKeys
	// Old servers (CentOS 6/7 era) only offer SHA-1 RSA signatures
	algos = append(algos, ssh.KeyAlgoRSA)
	if known == nil {
		return algos
	}
	var preferred []string
	switch known.Type() {
	case ssh.KeyAlgoRSA:
		preferred = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	default:
		preferred = []string{known.Type()}
	}
	out := append([]string{}, preferred...)
	for _, a := range algos {
		dup := false
		for _, p := range preferred {
			if a == p {
				dup = true
			}
		}
		if !dup {
			out = append(out, a)
		}
	}
	return out
}

// Limits for PuTTY v3 Argon2 parameters, which come from the key file itself:
// a crafted file must not make the phone allocate gigabytes.
const (
	maxArgon2MemoryKiB   = 256 * 1024
	maxArgon2Passes      = 64
	maxArgon2Parallelism = 16
)

// ParseSigner reads an OpenSSH / PEM private key or a PuTTY .ppk (v2 or v3).
// Errors carry ErrPassphraseNeeded or ErrBadKey codes.
func ParseSigner(keyText, passphrase string) (ssh.Signer, error) {
	data := []byte(strings.TrimSpace(keyText) + "\n")
	if strings.HasPrefix(strings.TrimSpace(keyText), "PuTTY-User-Key-File-") {
		return parsePuTTY(data, passphrase)
	}
	if passphrase != "" {
		signer, err := ssh.ParsePrivateKeyWithPassphrase(data, []byte(passphrase))
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, codeError(ErrPassphraseNeeded, "wrong passphrase")
		}
		if err != nil && (strings.Contains(err.Error(), "not an encrypted key") || strings.Contains(err.Error(), "not password protected")) {
			// a passphrase was given for a key that has none: just use the key
			signer, err = ssh.ParsePrivateKey(data)
		}
		if err != nil {
			return nil, codeError(ErrBadKey, err.Error())
		}
		return signer, nil
	}
	signer, err := ssh.ParsePrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return nil, codeError(ErrPassphraseNeeded, "")
	}
	if err != nil {
		return nil, codeError(ErrBadKey, err.Error())
	}
	return signer, nil
}

func parsePuTTY(data []byte, passphrase string) (ssh.Signer, error) {
	key, err := putty.New(data)
	if err != nil {
		return nil, codeError(ErrBadKey, "PuTTY key: "+err.Error())
	}
	if key.Argon2Memory > maxArgon2MemoryKiB || key.Argon2Passes > maxArgon2Passes || int(key.Argon2Parallelism) > maxArgon2Parallelism {
		return nil, codeError(ErrBadKey, "PuTTY key: key derivation settings are too large")
	}
	encrypted := key.Encryption != "" && key.Encryption != "none"
	if encrypted && passphrase == "" {
		return nil, codeError(ErrPassphraseNeeded, "")
	}
	raw, err := key.ParseRawPrivateKey([]byte(passphrase))
	if err != nil {
		if encrypted {
			// a wrong passphrase fails the PuTTY MAC check
			return nil, codeError(ErrPassphraseNeeded, "wrong passphrase")
		}
		return nil, codeError(ErrBadKey, "PuTTY key: "+err.Error())
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, codeError(ErrBadKey, "PuTTY key: "+err.Error())
	}
	return signer, nil
}

// KeyCheck validates a private key without connecting. It returns "" when the
// key is usable, otherwise the error code text (e.g. "PASSPHRASE_NEEDED").
func KeyCheck(keyText, passphrase string) string {
	if _, err := ParseSigner(keyText, passphrase); err != nil {
		return err.Error()
	}
	return ""
}

func authMethods(c *Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(c.PrivateKey) != "" {
		signer, err := ParseSigner(c.PrivateKey, c.Passphrase)
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		password := c.Password
		methods = append(methods,
			ssh.Password(password),
			// Many servers only allow passwords through keyboard-interactive
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					if !echos[i] {
						answers[i] = password
					}
				}
				return answers, nil
			}),
		)
	}
	return methods, nil
}

// Connect opens the TCP connection from this device, authenticates, starts a
// PTY shell and begins streaming output to the listener.
func Connect(c *Config, l Listener) (*Session, error) {
	if c == nil || l == nil {
		return nil, codeError(ErrConnect, "missing config or listener")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return nil, codeError(ErrConnect, "invalid port")
	}
	methods, err := authMethods(c)
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		return nil, codeError(ErrAuthFailed, "no password or key")
	}

	var known ssh.PublicKey
	if strings.TrimSpace(c.KnownHostKey) != "" {
		known, _, _, _, err = ssh.ParseAuthorizedKey([]byte(c.KnownHostKey))
		if err != nil {
			return nil, codeError(ErrConnect, "stored host key is invalid")
		}
	}
	var hostKeyErr error
	config := &ssh.ClientConfig{
		User: c.User,
		Auth: methods,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			detail := keyLine(key) + "\n" + fingerprint(key)
			switch {
			case known == nil:
				hostKeyErr = codeError(ErrHostKeyUnknown, detail)
			case string(known.Marshal()) != string(key.Marshal()):
				hostKeyErr = codeError(ErrHostKeyChanged, detail)
			default:
				return nil
			}
			return hostKeyErr
		},
		HostKeyAlgorithms: hostKeyAlgorithms(known),
		Timeout:           dialTimeout,
		ClientVersion:     "SSH-2.0-TabbyMobile",
	}
	config.SetDefaults()
	// Allow the SHA-1 group14 exchange as a last resort for old servers
	config.KeyExchanges = append(config.KeyExchanges, "diffie-hellman-group14-sha1")

	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, codeError(ErrConnect, err.Error())
	}
	// Bound the handshake; cleared once the session is up
	_ = conn.SetDeadline(time.Now().Add(dialTimeout + 15*time.Second))
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		if hostKeyErr != nil {
			return nil, hostKeyErr
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, codeError(ErrAuthFailed, "")
		}
		return nil, codeError(ErrConnect, err.Error())
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(sshConn, chans, reqs)

	sess, err := startShell(client, c)
	if err != nil {
		client.Close()
		return nil, codeError(ErrConnect, err.Error())
	}
	s := &Session{client: client, done: make(chan struct{})}
	s.session = sess.session
	s.stdin = sess.stdin

	go s.pump(sess.stdout, sess.stderr, l)
	go s.keepAlive()
	return s, nil
}

type shell struct {
	session        *ssh.Session
	stdin          io.WriteCloser
	stdout, stderr io.Reader
}

func startShell(client *ssh.Client, c *Config) (*shell, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return nil, err
	}
	term := c.Term
	if term == "" {
		term = "xterm-256color"
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 115200, ssh.TTY_OP_OSPEED: 115200}
	if err := session.RequestPty(term, max(c.Rows, 1), max(c.Cols, 1), modes); err != nil {
		return nil, err
	}
	// Best effort: most servers ignore env requests unless whitelisted
	_ = session.Setenv("LANG", "en_US.UTF-8")
	if err := session.Shell(); err != nil {
		return nil, err
	}
	return &shell{session: session, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

// pump forwards output to the listener (serialized) and reports the end once.
func (s *Session) pump(stdout, stderr io.Reader, l Listener) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	forward := func(r io.Reader) {
		defer wg.Done()
		buf := make([]byte, readBufferSize)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				mu.Lock()
				l.OnData(chunk)
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go forward(stdout)
	go forward(stderr)
	wg.Wait()

	reason := ""
	if err := s.session.Wait(); err != nil {
		var exit *ssh.ExitError
		var missing *ssh.ExitMissingError
		switch {
		case errors.As(err, &exit):
			reason = fmt.Sprintf("exit status %d", exit.ExitStatus())
		case errors.As(err, &missing):
			reason = "connection lost"
		default:
			reason = err.Error()
		}
	}
	s.Close()
	l.OnClose(reason)
}

func (s *Session) keepAlive() {
	ticker := time.NewTicker(keepAliveInterval)
	defer ticker.Stop()
	missed := 0
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			reply := make(chan error, 1)
			go func() {
				_, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil)
				reply <- err
			}()
			select {
			case err := <-reply:
				if err != nil {
					s.Close()
					return
				}
				missed = 0
			case <-time.After(keepAliveInterval):
				missed++
				if missed >= keepAliveMaxMiss {
					s.Close()
					return
				}
			case <-s.done:
				return
			}
		}
	}
}

// Write sends keyboard input to the shell.
func (s *Session) Write(data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.stdin.Write(data)
	return err
}

// Resize tells the server the new terminal size.
func (s *Session) Resize(cols, rows int) error {
	if cols < 1 || rows < 1 {
		return nil
	}
	return s.session.WindowChange(rows, cols)
}

// RunProbe runs one non-interactive command on its own channel of this
// connection (never in the user's shell) and returns stdout and stderr
// together, cut at maxBytes. It gives up after timeoutMs and returns what
// arrived so far. A non-zero exit status is not an error: the output is what
// the caller wants (used to detect the server's operating system).
func (s *Session) RunProbe(command string, maxBytes int, timeoutMs int) (string, error) {
	select {
	case <-s.done:
		return "", errors.New("session closed")
	default:
	}
	probe, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer probe.Close()
	out := &cappedBuffer{max: max(maxBytes, 0)}
	probe.Stdout = out
	probe.Stderr = out
	finished := make(chan struct{})
	go func() {
		_ = probe.Run(command)
		close(finished)
	}()
	timeout := time.Duration(max(timeoutMs, 1)) * time.Millisecond
	select {
	case <-finished:
	case <-time.After(timeout):
	case <-s.done:
	}
	return out.String(), nil
}

// cappedBuffer keeps the first max bytes written to it; safe for the two
// writers (stdout and stderr) of a probe.
type cappedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	// Report everything as written so the remote side is never blocked
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Close ends the session; the listener then gets OnClose. Safe to call twice.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.session.Close()
		s.client.Close()
	})
}
