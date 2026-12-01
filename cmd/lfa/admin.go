package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/store"
	"github.com/devsoftx/local-firewall-agent/internal/web"
)

const adminUsage = `Usage:
  lfa admin set-password [--config PATH] [--user NAME]

set-password creates the dashboard user (admin by default) or gives it a
new password, and signs out its sessions. On a terminal it asks twice,
without echo; otherwise it reads one line from standard input. The
password needs at least 12 characters. It works while the daemon runs.
`

var userName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func cmdAdmin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, adminUsage)
		return 2
	}
	switch args[0] {
	case "set-password":
	case "help", "-h", "--help":
		fmt.Fprint(stdout, adminUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "lfa admin: unknown command %q\n\n%s", args[0], adminUsage)
		return 2
	}
	fs := flag.NewFlagSet("admin set-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to config.yaml (default "+config.DefaultPath+" if it exists)")
	user := fs.String("user", "admin", "the dashboard user")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || !userName.MatchString(*user) {
		fmt.Fprintln(stderr, "lfa admin set-password: --user is lower-case letters, digits, '-' and '_', starting with a letter")
		return 2
	}
	cfg, err := testConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	pass, err := readPassword(stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "lfa admin set-password: %v\n", err)
		return 1
	}
	if err := web.CheckPassword(pass); err != nil {
		fmt.Fprintf(stderr, "lfa admin set-password: %v\n", err)
		return 1
	}
	hash, err := web.HashPassword(ctx, pass)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, store.FileName), store.Options{Logger: newLogger(stderr, cfg.SlogLevel())})
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	defer st.Close()
	if err := st.SetPassword(ctx, *user, hash, time.Now(), "lfa admin", ""); err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Password set for %s. Its sessions are signed out.\n", *user)
	return 0
}

// readPassword asks twice without echo on a terminal, or reads one line
// from a pipe.
func readPassword(stdin io.Reader, prompt io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok {
		if t, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			first, err := readHidden(f, t, prompt, "New password: ")
			if err != nil {
				return "", err
			}
			again, err := readHidden(f, t, prompt, "Again: ")
			if err != nil {
				return "", err
			}
			if first != again {
				return "", errors.New("the passwords differ")
			}
			return first, nil
		}
	}
	line, err := bufio.NewReader(io.LimitReader(stdin, web.MaxPassword+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readHidden(f *os.File, t *unix.Termios, prompt io.Writer, label string) (string, error) {
	fmt.Fprint(prompt, label)
	quiet := *t
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	fd := int(f.Fd())
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return "", err
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, t)
		fmt.Fprintln(prompt)
	}()
	line, err := bufio.NewReader(io.LimitReader(f, web.MaxPassword+2)).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
