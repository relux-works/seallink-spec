package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Real Go net/http client (default Go-http-client/1.1 UA and Go TLS stack). Prints: status bytes sha256 url
func main() {
	c := &http.Client{Timeout: 120 * time.Second}
	for _, u := range os.Args[1:] {
		resp, err := c.Get(u)
		if err != nil {
			fmt.Printf("ERR %s %v\n", u, err)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("%d %d %x %s\n", resp.StatusCode, len(b), sha256.Sum256(b), u)
	}
}
