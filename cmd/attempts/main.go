package main

import (
	"database/sql"
	"fmt"
	"log"

	_ "modernc.org/sqlite"
)

const databaseURL = "file:data/honeypot.db?mode=ro&_pragma=busy_timeout(5000)"

const latestAttempts = `
SELECT id, time, ip, client_version, username, password
FROM attempts
ORDER BY id DESC
LIMIT 20`

func main() {
	db, err := sql.Open("sqlite", databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	rows, err := db.Query(latestAttempts)
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()

	for rows.Next() {
		var id int
		var when, ip, client, username, password string
		if err := rows.Scan(&id, &when, &ip, &client, &username, &password); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%d %s %s client=%q user=%q password=%q\n", id, when, ip, client, username, password)
	}
	if err := rows.Err(); err != nil {
		log.Fatal(err)
	}
}
