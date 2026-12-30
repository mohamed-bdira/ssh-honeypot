package main

import (
	"log"
	"net"
	"time"
)

const listenAddress = "127.0.0.1:2222"

func main() {
	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v", listenAddress, err)
	}
	defer listener.Close()

	log.Println("honeypot listening on", listenAddress)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Println("accept failed", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()

	log.Println("connection from", conn.RemoteAddr())
}
