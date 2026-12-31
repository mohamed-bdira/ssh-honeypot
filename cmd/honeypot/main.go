package main

import (
	"errors"
	"log"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	listenAddress = "127.0.0.1:2222"
	hostKeyPath   = "data/host_key"
	databasePath  = "data/honeypot.db"
	serverVersion = "SSH-2.0-OpenSSH_9.6p1"
	loginTimeout  = 60 * time.Second
)

func main() {
	hostKey, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		log.Fatal(err)
	}
	log.Println("host key fingerprint", ssh.FingerprintSHA256(hostKey.PublicKey()))

	store, err := openStore(databasePath)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	config := newServerConfig(store, hostKey)

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v", listenAddress, err)
	}
	defer listener.Close()

	log.Println("honeypot listening on", listenAddress)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Println("accept failed:", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handleConnection(conn, config)
	}
}

func newServerConfig(store *Store, hostKey ssh.Signer) *ssh.ServerConfig {
	config := &ssh.ServerConfig{
		ServerVersion: serverVersion,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return refusePassword(store, meta, password)
		},
	}
	config.AddHostKey(hostKey)
	return config
}

func refusePassword(store *Store, meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	attempt := newAttempt(meta, password)
	if err := store.SaveAttempt(attempt); err != nil {
		log.Println("cannot save attempt:", err)
	} else {
		log.Printf("attempt saved from %s as %q", attempt.IP, attempt.Username)
	}
	return nil, errors.New("access denied")
}

func handleConnection(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()

	log.Println("connection from", conn.RemoteAddr())

	if err := conn.SetDeadline(time.Now().Add(loginTimeout)); err != nil {
		log.Println("cannot set deadline:", err)
		return
	}

	sshConn, _, _, err := ssh.NewServerConn(conn, config)
	if err != nil {
		log.Printf("login ended for %s: %v", conn.RemoteAddr(), err)
		return
	}
	defer sshConn.Close()
}
