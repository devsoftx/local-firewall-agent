package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// DeviceEdit is the owner's change to a device from the dashboard (SPEC
// section 13). Nil fields are left as they are.
type DeviceEdit struct {
	MAC   string
	Label *string
	Model *string
	// Class is a class (iot, computer, phone, network, unknown), which
	// then stays the owner's, or "auto" to give the device back to
	// classification.
	Class *string
	// Baseline adds a destination to the device's baseline, as the
	// owner's: a flow there is no longer a new destination.
	Baseline *BaselineAdd
}

// BaselineAdd is one baseline key (SPEC section 7): a registrable domain
// or an address, a port and a protocol.
type BaselineAdd struct {
	Destination string
	Port        uint16
	Proto       string
}

// Errors from Edit. ErrInvalid marks an edit the owner must change.
var (
	ErrNoDevice   = errors.New("no such device")
	ErrNotRunning = errors.New("the inventory is not running")
	ErrInvalid    = errors.New("invalid device edit")
)

// invalidEdit is an ErrInvalid with its own message.
type invalidEdit string

func (e invalidEdit) Error() string        { return string(e) }
func (e invalidEdit) Is(target error) bool { return target == ErrInvalid }

func invalid(format string, args ...any) error { return invalidEdit(fmt.Sprintf(format, args...)) }

// Limits on the owner's text.
const (
	MaxLabel = 64
	MaxModel = 64
)

// Classes are the device classes the owner may set.
var Classes = []string{"iot", "computer", "phone", "network", "unknown"}

type editReq struct {
	e     DeviceEdit
	sync  bool // the clock is synchronized now: ClockSynced
	reply chan editReply
}

type editReply struct {
	view DeviceView
	err  error
}

// DeviceView is a device as the inventory holds it, after an edit.
type DeviceView struct {
	Device  store.Device
	Changed []string // the fields the edit changed
	KEV     []string // possible KEV matches (SPEC section 7)
	// BaselineSize is how many destinations the baseline holds.
	BaselineSize int
}

// Edit applies e on the inventory's goroutine, so it never races with
// event processing, and has the change written at once. It returns the
// device as it now is, with the fields that changed (none when e changed
// nothing: an edit with only a MAC reads the device). It waits for Run to
// take the edit, or for ctx.
func (inv *Inventory) Edit(ctx context.Context, e DeviceEdit) (DeviceView, error) {
	if err := checkEdit(e); err != nil {
		return DeviceView{}, err
	}
	r := editReq{e: e, reply: make(chan editReply, 1)}
	select {
	case inv.edits <- r:
	case <-ctx.Done():
		return DeviceView{}, ErrNotRunning
	}
	select {
	case rep := <-r.reply:
		return rep.view, rep.err
	case <-ctx.Done():
		return DeviceView{}, ErrNotRunning
	}
}

// ClockSynced tells the inventory that the system clock is synchronized.
// Devices first seen before, while the clock may have been far off, get
// their first_seen and learning window from now (D-037): a clock that
// started days behind must not end their learning before it began. It
// returns how many devices were reset.
func (inv *Inventory) ClockSynced(ctx context.Context) (int, error) {
	r := editReq{sync: true, reply: make(chan editReply, 1)}
	select {
	case inv.edits <- r:
	case <-ctx.Done():
		return 0, ErrNotRunning
	}
	select {
	case rep := <-r.reply:
		return rep.view.BaselineSize, rep.err
	case <-ctx.Done():
		return 0, ErrNotRunning
	}
}

// applySync runs on the inventory's goroutine.
func (inv *Inventory) applySync() editReply {
	n := inv.resetPreSync()
	inv.unsynced = false
	return editReply{view: DeviceView{BaselineSize: n}}
}

// resetPreSync gives each device first seen before the clock was
// synchronized (in this run, or in one that stopped before it was) its
// first_seen and a new learning window from now. It returns how many.
func (inv *Inventory) resetPreSync() int {
	now := inv.clock.Now()
	n := 0
	for _, d := range inv.devices {
		if !d.rec.PreSync {
			continue
		}
		d.rec.PreSync = false
		d.rec.FirstSeen, d.rec.LearningUntil = now, now.Add(inv.cfg.LearningWindow)
		if d.rec.LastSeen.Before(now) {
			d.rec.LastSeen = now
		}
		d.dirty = true
		n++
	}
	if n > 0 {
		inv.log.Info("clock synchronized: learning windows restarted for devices first seen before", "devices", n)
	}
	return n
}

// ownerText reports whether s is fit for a label or model: printable, no
// control or format characters, at most limit runes.
func ownerText(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) })
}

func checkEdit(e DeviceEdit) error {
	switch {
	case e.Label != nil && !ownerText(*e.Label, MaxLabel):
		return invalid("a label is at most %d characters, without control characters", MaxLabel)
	case e.Model != nil && !ownerText(*e.Model, MaxModel):
		return invalid("a model is at most %d characters, without control characters", MaxModel)
	case e.Class != nil && *e.Class != "auto" && !slices.Contains(Classes, *e.Class):
		return invalid("class %q is not auto or one of %s", *e.Class, strings.Join(Classes, ", "))
	}
	if b := e.Baseline; b != nil {
		if b.Destination == "" || len(b.Destination) > maxDestLen || strings.ContainsFunc(b.Destination, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return invalid("a baseline destination is a domain or an address")
		}
		if b.Proto == "" || len(b.Proto) > 16 || strings.ContainsFunc(b.Proto, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
			return invalid("a baseline protocol is a name like tcp or udp")
		}
	}
	return nil
}

// applyEdit runs on the inventory's goroutine.
func (inv *Inventory) applyEdit(e DeviceEdit) editReply {
	inv.takeUpdates()
	d := inv.devices[e.MAC]
	if d == nil {
		return editReply{err: ErrNoDevice}
	}
	var changed []string
	if e.Label != nil && *e.Label != d.rec.Label {
		d.rec.Label = strings.Clone(*e.Label)
		changed = append(changed, "label")
	}
	if e.Model != nil && *e.Model != d.rec.Model {
		d.rec.Model = strings.Clone(*e.Model)
		changed = append(changed, "model")
	}
	if c := e.Class; c != nil {
		if *c == "auto" {
			if d.rec.ClassSource == "user" {
				d.rec.ClassSource = "auto"
				inv.reclassify(d)
				changed = append(changed, "class")
			}
		} else if *c != d.rec.Class || d.rec.ClassSource != "user" {
			d.rec.Class, d.rec.ClassSource = *c, "user"
			changed = append(changed, "class")
		}
	}
	if b := e.Baseline; b != nil {
		k := baseKey{b.Destination, b.Port, b.Proto}
		if _, ok := d.baseline[k]; !ok {
			if len(d.baseline) >= inv.cfg.BaselineMax || inv.baselineN >= maxBaselineAll {
				return editReply{view: inv.view(d, changed), err: invalid("the device's baseline is full")}
			}
			d.baseline[k] = struct{}{}
			inv.baselineN++
			d.newBase = append(d.newBase, store.BaselineEntry{
				MAC: d.rec.MAC, Destination: strings.Clone(k.dest), Port: k.port, Proto: strings.Clone(k.proto),
				FirstSeen: inv.clock.Now(), Source: "owner",
			})
			changed = append(changed, "baseline")
		}
	}
	if len(changed) > 0 {
		d.dirty = true
		// Write now rather than at the next minute's flush. The flusher's
		// queue is in order, so an earlier batch cannot undo this one.
		inv.takeFailed()
		b := inv.takeBatch(false)
		b.now = true
		if inv.send(b) { // send puts a batch it cannot hand over back itself
			inv.lastFlush = inv.clock.Now()
		}
	}
	return editReply{view: inv.view(d, changed)}
}

func (inv *Inventory) view(d *device, changed []string) DeviceView {
	return DeviceView{Device: cloneDevice(d.rec), Changed: changed, KEV: slices.Clone(inv.kevMatches(d)), BaselineSize: len(d.baseline)}
}
