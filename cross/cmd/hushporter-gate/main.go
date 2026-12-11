// hushporter-gate: Hushporter's gate for Linux.
//
//	hushporter-gate init --policy FILE   make the vault (confirm the policy, set the password, type each value)
//	hushporter-gate serve [--port N]     unlock the vault and serve on 127.0.0.1 (default 8899)
//
// Everything secret is typed in pinentry; nothing secret is an argument, an
// environment variable or a file in the clear.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"hushporter-cross/gate"
	"hushporter-cross/harden"
)

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "hushporter-gate: "+msg)
	os.Exit(78)
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: hushporter-gate init --policy FILE | serve [--port N]")
	}
	if err := harden.Process(); err != nil {
		fail("refusing to start: " + err.Error())
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	policy := fs.String("policy", "", "the policy file to put in a new vault")
	port := fs.Int("port", 8899, "the loopback port to serve on")
	fs.Parse(os.Args[2:])
	path := gate.DefaultVault()
	switch os.Args[1] {
	case "init":
		if *policy == "" {
			fail("init needs --policy FILE")
		}
		if err := gate.Init(*policy, path); err != nil {
			fail("no vault made: " + err.Error())
		}
		fmt.Println("vault made at " + path)
	case "serve":
		v, err := gate.Unlock(path)
		if err != nil {
			fail("refusing to start: " + err.Error())
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*port))
		if err != nil {
			fail("cannot listen on port " + strconv.Itoa(*port))
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		go func() { <-stop; ln.Close() }()
		fmt.Println("listening http://" + ln.Addr().String())
		err = gate.ServeVault(v, ln)
		v.Wipe()
		if err != nil && !isClosed(err) {
			fail(err.Error())
		}
	default:
		fail("unknown command " + strconv.Quote(os.Args[1]))
	}
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }
