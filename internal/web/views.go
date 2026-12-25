package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// page is what every template gets. Network-derived strings reach the
// templates only as data, which html/template escapes; nothing is ever
// passed as template.HTML (SPEC section 13).
type page struct {
	Title  string
	Nav    string
	User   string
	CSRF   string
	Error  string
	Notice string
	// Labels are the owner's labels by MAC address, for pages that name
	// devices.
	Labels map[string]string
	Data   any
}

// deviceRef is what the "device" template shows: the owner's label, else
// the MAC address.
type deviceRef struct{ MAC, Label string }

// destRef is what the "dest" template shows: the owner's label of the home
// device a destination is, linking to it, else the destination's Text.
type destRef struct {
	deviceRef
	Text string
}

// destOf names a destination of e. The device comes from the MAC address
// the event recorded, not from who has the IP address now (D-139).
func destOf(labels map[string]string, text string, e *event.Event) destRef {
	d := destRef{Text: text}
	mac := destMAC(e)
	if l := labels[mac]; mac != "" && text != "" && l != "" {
		d.deviceRef = deviceRef{MAC: mac, Label: l}
	}
	return d
}

// destMAC is the MAC address of the home device e went to: the device
// itself for ingress, the peer for lateral. It is empty for a DNS event,
// whose destination is the name asked for, not the resolver.
func destMAC(e *event.Event) string {
	peer := ""
	switch f := e.Fields.(type) {
	case *event.FlowStartFields:
		peer = f.PeerMAC
	case *event.FlowEndFields:
		peer = f.PeerMAC
	case *event.TLSHelloFields:
		peer = f.PeerMAC
	default:
		return ""
	}
	switch e.Direction {
	case event.Ingress:
		return e.DeviceMAC
	case event.Lateral:
		return peer
	}
	return ""
}

type views struct {
	pages map[string]*template.Template
}

var funcs = template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04:05")
	},
	"pretty": func(b []byte) string {
		var buf bytes.Buffer
		if json.Indent(&buf, b, "", "  ") != nil {
			return string(b)
		}
		return buf.String()
	},
	"join": strings.Join,
	"device": func(labels map[string]string, mac string) deviceRef {
		return deviceRef{MAC: mac, Label: labels[mac]}
	},
	// dest names the destination of a stored event, given as JSON.
	"dest": func(labels map[string]string, text string, data []byte) destRef {
		var e event.Event
		if len(data) == 0 || json.Unmarshal(data, &e) != nil {
			return destRef{Text: text}
		}
		return destOf(labels, text, &e)
	},
	// Phones make up a MAC address per network, so no vendor can be looked up.
	"random": func(mac string) bool {
		hw, err := net.ParseMAC(mac)
		return err == nil && hw[0]&2 != 0 // locally administered
	},
	"list":    func(v ...string) []string { return v },
	"network": alert.NetworkLine,
	"tls":     alert.TLSName,
	"date":    func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	// conn is what a flow_end showed in clear, or nil.
	"conn": func(e *event.Event) *event.FlowEndFields {
		if e == nil {
			return nil
		}
		f, _ := e.Fields.(*event.FlowEndFields)
		if f == nil || f.TLSVersion == "" && f.Certificate == nil && f.UserAgent == "" {
			return nil
		}
		return f
	},
	"networklabel": alert.NetworkLabel,
	// asnet is the network of a top destination, from its earliest alert's
	// event; none for DNS, whose network is the resolver's.
	"asnet": func(c store.DestinationCount) string {
		var e event.Event
		if c.Event == nil || json.Unmarshal(c.Event, &e) != nil || alert.NetworkLabel(&e) != "Network" {
			return ""
		}
		return alert.NetworkLine(e.Remote)
	},
	"sev": func(s string) string { return "sev-" + strings.Map(alnum, s) },
	// bytes writes a count of bytes in decimal units: "1.2 GB".
	"bytes": humanBytes,
}

func alnum(r rune) rune {
	if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
		return r
	}
	return -1
}

func loadViews() (*views, error) {
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	v := &views{pages: map[string]*template.Template{}}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", n)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", n, err)
		}
		v.pages[base] = t
	}
	return v, nil
}

// render executes the named page in the layout. A fragment (an HTMX
// request for part of a page) renders the page's "fragment" template
// alone when it has one.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	t := s.views.pages[name]
	if t == nil {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	if sess := sessionOf(r); sess != nil {
		p.User, p.CSRF = sess.user, sess.csrf
	}
	root := "layout"
	if r.Header.Get("HX-Request") == "true" && t.Lookup("fragment") != nil {
		root = "fragment"
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, root, p); err != nil {
		s.log.Error("template failed", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// staticHandler serves the embedded assets.
func staticHandler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	fsrv := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		http.StripPrefix("/static/", fsrv).ServeHTTP(w, r)
	})
}
