package sshbackup

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestBackupSSHMockServer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey failed: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "admin" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
		ServerVersion: "SSH-2.0-Cisco-1.25",
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		sConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)

		for newChan := range chans {
			if newChan.ChannelType() != "session" {
				_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer ch.Close()
				for req := range requests {
					switch req.Type {
					case "pty-req":
						_ = req.Reply(true, nil)
					case "shell":
						_ = req.Reply(true, nil)
						go serveMockShell(ch)
					default:
						_ = req.Reply(false, nil)
					}
				}
			}()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	res, err := BackupSSH(host, port, "admin", "secret", "", "cisco-ios")
	if err != nil {
		t.Fatalf("BackupSSH failed: %v", err)
	}
	if res.Hostname != "SW-ACCESS-01" {
		t.Fatalf("hostname = %q, want SW-ACCESS-01", res.Hostname)
	}
	if res.Extension != ".cfg" {
		t.Fatalf("ext = %q, want .cfg", res.Extension)
	}
	if !strings.Contains(string(res.Data), "interface GigabitEthernet1/0/1") {
		t.Fatalf("missing config content: %s", string(res.Data))
	}
}

func serveMockShell(ch ssh.Channel) {
	_, _ = io.WriteString(ch, "SW-ACCESS-01# ")
	scanner := bufio.NewScanner(ch)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "terminal length 0":
			_, _ = io.WriteString(ch, "SW-ACCESS-01# ")
		case line == "show running-config":
			_, _ = io.WriteString(ch, "show running-config\r\n!\r\nhostname SW-ACCESS-01\r\n!\r\ninterface GigabitEthernet1/0/1\r\n switchport mode access\r\n switchport access vlan 10\r\n!\r\nend\r\nSW-ACCESS-01# ")
		case line == "exit":
			return
		default:
			_, _ = io.WriteString(ch, "SW-ACCESS-01# ")
		}
	}
}

func TestSelectProfileComwarePrompt(t *testing.T) {
	vendorID, _, disableCmds, backupCmd, ext := selectProfile("SSH-2.0-OpenSSH_7.4", "\n<SW-ACCESS-01>", "")
	if vendorID != "hpe-comware" {
		t.Fatalf("vendorID = %q, want hpe-comware", vendorID)
	}
	if backupCmd != "display current-configuration" {
		t.Fatalf("backupCmd = %q, want display current-configuration", backupCmd)
	}
	if ext != ".cfg" {
		t.Fatalf("ext = %q, want .cfg", ext)
	}
	if len(disableCmds) < 2 {
		t.Fatalf("expected both screen-length disable commands, got %v", disableCmds)
	}
}

func TestIsValidConfigOutput(t *testing.T) {
	errOut := "                   ^\r\nError: Unrecognized command found at '^' position.\r\n"
	if isValidConfigOutput(errOut) {
		t.Fatal("expected Comware error message to be rejected")
	}

	validCfg := "#\r\n version 7.1.070, Release 6329\r\n#\r\n sysname SW-ACCESS-01\r\n#\r\nvlan 1\r\n#\r\ninterface GigabitEthernet1/0/1\r\n port link-type access\r\n#\r\nreturn\r\n"
	if !isValidConfigOutput(validCfg) {
		t.Fatal("expected valid Comware config to be accepted")
	}
}
