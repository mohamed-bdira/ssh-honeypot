package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const createTable = `
CREATE TABLE IF NOT EXISTS attempts (
	id             INTEGER PRIMARY KEY,
	time           TEXT NOT NULL,
	ip             TEXT NOT NULL,
	client_version TEXT NOT NULL,
	username       TEXT NOT NULL,
	password       TEXT NOT NULL
)`

const insertAttempt = `
INSERT INTO attempts (time, ip, client_version, username, password)
VALUES (?, ?, ?, ?, ?)`

type Store struct {
	db *sql.DB
}

func openStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create database folder: %w", err)
	}

	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(createTable); err != nil {
		db.Close()
		return nil, fmt.Errorf("create attempts table: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) SaveAttempt(a Attempt) error {
	_, err := s.db.Exec(insertAttempt, a.Time.Format(time.RFC3339), a.IP, a.ClientVersion, a.Username, a.Password)
	return err
}

func (s *Store) Close() error {
	return s.db.Close()
}
