package hasher_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/northbright/hasher"
	"github.com/northbright/iocopy"
)

func ExampleSupportedHashAlgs() {
	algs := hasher.SupportedHashAlgs()
	l := len(algs)

	for i, alg := range algs {
		fmt.Printf("%v: %v", i, alg)
		if i != l-1 {
			fmt.Printf("\n")
		}
	}

	// Output:
	// 0: BLAKE2B-512
	// 1: CRC-32
	// 2: MD5
	// 3: SHA-1
	// 4: SHA-256
	// 5: SHA-512
}

func ExampleComputeChecksumsBufferWithProgress() {
	// SHA-256: dd9e772686ed908bcff94b6144322d4e2473a7dcd7c696b7e8b6d12f23c887fd
	url := "https://dl.google.com/go/go1.23.1.darwin-amd64.pkg"

	// Get content-length using HEAD request.
	// No content-length header found in response after do GET request.
	req, err := http.NewRequest("HEAD", url, nil)
	if err != nil {
		log.Printf("http.NewRequest() for %s error: %v", url, err)
		return
	}

	c := &http.Client{}
	resp1, err := c.Do(req)
	if err != nil {
		log.Printf("do HEAD request error: %v, url: %v", err, url)
		return
	}
	defer resp1.Body.Close()

	// Try to get size of the file.
	str := resp1.Header.Get("Content-Length")
	if len(str) == 0 {
		log.Printf("failed to get Content-Length")
		return
	}
	size, _ := strconv.ParseInt(str, 10, 64)

	// Do GET request.
	resp2, err := http.Get(url)
	if err != nil {
		log.Printf("http.Get() error: %v, url: %s", err, url)
		return
	}
	defer resp2.Body.Close()

	ctx := context.Background()
	algs := []string{"MD5", "SHA-1", "SHA-256", "BLAKE2b-512"}
	buf := make([]byte, 1024*640)

	n, checksums, err := hasher.ComputeChecksumsBufferWithProgress(
		// Context.
		ctx,
		// Hash algorithms.
		algs,
		// Reader.
		resp2.Body,
		// Buffer.
		buf,
		// Total size.
		size,
		// Callback to report progress.
		iocopy.OnWrittenFunc(func(total, prev, current int64, percent float32) {
			log.Printf("%v / %v(%.2f%%) computed", prev+current, total, percent)
		}),
	)

	log.Printf("compute checksums done. %d bytes computed", n)
	for alg, checksum := range checksums {
		log.Printf("%s: %x", alg, checksum)
	}

	fmt.Printf("SHA-256: %x", checksums["SHA-256"])

	// Output:
	// SHA-256: dd9e772686ed908bcff94b6144322d4e2473a7dcd7c696b7e8b6d12f23c887fd
}
