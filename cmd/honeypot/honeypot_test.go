package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	t.Chdir(t.TempDir())

	store, err := openStore(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func readAttempt(t *testing.T, store *Store) Attempt {
	t.Helper()

	var count int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM attempts").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("got %d saved attempts, want 1", count)
	}

	var a Attempt
	var when string
	row := store.db.QueryRow("SELECT time, ip, client_version, username, password FROM attempts")
	if err := row.Scan(&when, &a.IP, &a.ClientVersion, &a.Username, &a.Password); err != nil {
		t.Fatal(err)
	}

	parsed, err := time.Parse(time.RFC3339, when)
	if err != nil {
		t.Fatal(err)
	}
	a.Time = parsed
	return a
}

func TestSaveAttemptKeepsHostileText(t *testing.T) {
	passwords := []string{
		"hello123",
		"",
		"x'); DROP TABLE attempts;--",
		"quotes \" and ' and é",
		"line\nbreak and \x1b[31m colour",
	}

	for _, password := range passwords {
		t.Run(password, func(t *testing.T) {
			store := openTestStore(t)
			want := Attempt{
				Time:          time.Date(2026, 12, 31, 8, 30, 0, 0, time.UTC),
				IP:            "192.0.2.10",
				ClientVersion: "SSH-2.0-Test",
				Username:      "root",
				Password:      password,
			}

			if err := store.SaveAttempt(want); err != nil {
				t.Fatal(err)
			}
			if got := readAttempt(t, store); got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestHostKeyStaysTheSame(t *testing.T) {
	t.Chdir(t.TempDir())

	first, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Error("host key changed after a restart")
	}
}

func TestLoginIsRefusedAndSaved(t *testing.T) {
	store := openTestStore(t)
	hostKey, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		handleConnection(conn, newServerConfig(store, hostKey))
	}()

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("made-up-password")},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
		ClientVersion:   "SSH-2.0-TestClient",
		Timeout:         5 * time.Second,
	})
	if err == nil {
		client.Close()
		t.Fatal("login succeeded, want it refused")
	}

	got := readAttempt(t, store)
	if got.IP != "127.0.0.1" {
		t.Errorf("IP = %q, want 127.0.0.1", got.IP)
	}
	if got.ClientVersion != "SSH-2.0-TestClient" {
		t.Errorf("ClientVersion = %q, want SSH-2.0-TestClient", got.ClientVersion)
	}
	if got.Username != "root" {
		t.Errorf("Username = %q, want root", got.Username)
	}
	if got.Password != "made-up-password" {
		t.Errorf("Password = %q, want made-up-password", got.Password)
	}
	if age := time.Since(got.Time); age < 0 || age > time.Minute {
		t.Errorf("Time = %v, want about now", got.Time)
	}
}
