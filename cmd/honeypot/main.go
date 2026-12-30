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
	hostKeyPath = "data/host_key"
	serverVersion = "SSH-2.0-OpenSSH_9.6p1"
	loginTimeout = 60 * time.Second
)

func main() {
	hostKey, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil{
		log.Fatal(err)
	}
	log.Println("Host key fingerprint", ssh.FingerprintSHA256(hostKey.PublicKey()))

	config := &ssh.ServerConfig{
		ServerVersion: serverVersion,
		PasswordCallback: refusePassword,
	}
	config.AddHostKey(hostKey)

	listner, err := net.Listen("tcp", listenAddress)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v", listenAddress, err)
	}
	defer listner.Close()

	log.Println("honeypot listening on", listenAddress)

	for{
		conn, err := listner.Accept()
		if err != nil{
			log.Println("accept failed:", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handleConnection(conn, config)
	}
}

func refusePassword(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	log.Printf("login attempt from %s as %q", meta.RemoteAddr(), meta.User())
	return nil, errors.New("access denied")
}

func handleConnection(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()

	log.Println("connection from", conn.RemoteAddr())

	if err := conn.SetDeadline(time.Now().Add(loginTimeout)); err != nil{
		log.Println("cannot set deadline:", err)
		return
	}

	sshConn, _, _, err := ssh.NewServerConn(conn, config)
	if err != nil{
		log.Printf("login ended for %s: %v", conn.RemoteAddr(), err)
		return
	}
	defer sshConn.Close()
}
