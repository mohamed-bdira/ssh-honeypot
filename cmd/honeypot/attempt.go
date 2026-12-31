package main

import (
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

type Attempt struct {
	Time          time.Time
	IP            string
	ClientVersion string
	Username      string
	Password      string
}

func newAttempt(meta ssh.ConnMetadata, password []byte) Attempt {
	address := meta.RemoteAddr().String()
	ip, _, err := net.SplitHostPort(address)
	if err != nil {
		ip = address
	}

	return Attempt{
		Time:          time.Now().UTC(),
		IP:            ip,
		ClientVersion: string(meta.ClientVersion()),
		Username:      meta.User(),
		Password:      string(password),
	}
}
