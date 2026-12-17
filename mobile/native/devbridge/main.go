// Command devbridge is a DEVELOPMENT-ONLY helper: it lets the mobile UI run in
// a desktop browser (`npm run dev`) with the same Go SSH engine the phones use.
// It only listens on loopback, requires a random token and only accepts
// localhost origins. It is never part of the mobile apps.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/net/websocket"
	"tabbymobile/sshcore"
)

type message struct {
	Op           string `json:"op"`
	Host         string `json:"host,omitempty"`
	Port         int    `json:"port,omitempty"`
	User         string `json:"user,omitempty"`
	Password     string `json:"password,omitempty"`
	PrivateKey   string `json:"privateKey,omitempty"`
	Passphrase   string `json:"passphrase,omitempty"`
	KnownHostKey string `json:"knownHostKey,omitempty"`
	Cols         int    `json:"cols,omitempty"`
	Rows         int    `json:"rows,omitempty"`
	Data         string `json:"data,omitempty"`
	Message      string `json:"message,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Command      string `json:"command,omitempty"`
	MaxBytes     int    `json:"maxBytes,omitempty"`
	TimeoutMs    int    `json:"timeoutMs,omitempty"`
	Output       string `json:"output,omitempty"`
}

type wsListener struct {
	mu sync.Mutex
	ws *websocket.Conn
}

func (l *wsListener) send(m message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = websocket.JSON.Send(l.ws, m)
}

func (l *wsListener) OnData(data []byte) {
	l.send(message{Op: "data", Data: base64.StdEncoding.EncodeToString(data)})
}

func (l *wsListener) OnClose(reason string) {
	l.send(message{Op: "close", Reason: reason})
	l.ws.Close()
}

func isLocalOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8022", "loopback address to listen on")
	tokenFlag := flag.String("token", "", "fixed token (default: random)")
	flag.Parse()
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("devbridge only listens on a loopback address")
	}
	token := *tokenFlag
	if token == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		token = hex.EncodeToString(b)
	}

	server := websocket.Server{
		Handshake: func(c *websocket.Config, r *http.Request) error {
			if !isLocalOrigin(r.Header.Get("Origin")) {
				return fmt.Errorf("origin not allowed")
			}
			if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("token")), []byte(token)) != 1 {
				return fmt.Errorf("bad token")
			}
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			defer ws.Close()
			l := &wsListener{ws: ws}
			var first message
			if err := websocket.JSON.Receive(ws, &first); err != nil || first.Op != "connect" {
				return
			}
			cfg := sshcore.NewConfig()
			cfg.Host, cfg.Port, cfg.User = first.Host, first.Port, first.User
			cfg.Password, cfg.PrivateKey, cfg.Passphrase = first.Password, first.PrivateKey, first.Passphrase
			cfg.KnownHostKey, cfg.Cols, cfg.Rows = first.KnownHostKey, first.Cols, first.Rows
			session, err := sshcore.Connect(cfg, l)
			if err != nil {
				l.send(message{Op: "error", Message: err.Error()})
				return
			}
			defer session.Close()
			l.send(message{Op: "connected"})
			for {
				var m message
				if err := websocket.JSON.Receive(ws, &m); err != nil {
					return
				}
				switch m.Op {
				case "write":
					if data, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
						_ = session.Write(data)
					}
				case "resize":
					_ = session.Resize(m.Cols, m.Rows)
				case "probe":
					// Answered asynchronously so keystrokes keep flowing meanwhile
					go func(m message) {
						out, _ := session.RunProbe(m.Command, m.MaxBytes, m.TimeoutMs)
						l.send(message{Op: "probe", Output: out})
					}(m)
				case "disconnect":
					return
				}
			}
		},
	}
	fmt.Printf("devbridge on %s\nIn the browser console: localStorage.setItem('tm.devBridge', 'ws://%s/?token=%s')\n", *addr, *addr, token)
	log.Fatal(http.ListenAndServe(*addr, server))
}
