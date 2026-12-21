package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"switchbackup/internal/server"
	"switchbackup/internal/vault"
)

func main() {
	v, err := vault.New()
	if err != nil {
		os.Exit(1)
	}
	defer v.Destroy()

	done := make(chan struct{})
	var httpSrv *http.Server

	app, err := server.New(v, func() {
		select {
		case <-done:
		default:
			close(done)
		}
	})
	if err != nil {
		v.Destroy()
		os.Exit(1)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		v.Destroy()
		os.Exit(1)
	}

	httpSrv = &http.Server{
		Handler: app.Handler(),
	}

	go func() {
		_ = httpSrv.Serve(ln)
	}()

	url := fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), app.Token())
	server.OpenIsolatedBrowser(url, true)

	// Startup watchdog: exit if browser never connects within 60 seconds
	go func() {
		time.Sleep(60 * time.Second)
		if !app.EverConnected() {
			select {
			case <-done:
			default:
				close(done)
			}
		}
	}()

	// Wait for graceful shutdown from UI or OS signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case <-done:
	case <-sigCh:
	}

	_ = httpSrv.Close()
	v.Destroy()
	os.Exit(0)
}
