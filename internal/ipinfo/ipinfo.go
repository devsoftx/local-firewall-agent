// Package ipinfo says which network a public address belongs to: the
// autonomous system that announces it, that system's name, and a country.
// It reads two databases in MaxMind's MMDB format that feed sync keeps in
// data_dir (SPEC sections 6 and 9). Lookups happen on the Pi and connect
// nowhere.
//
// Both files are remote data (invariant I6): names are cleaned, and a
// damaged database gives errors or nothing, never a panic (FuzzOpen).
package ipinfo

import (
	"errors"
	"fmt"
	"net/netip"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// maxOwner caps a network owner's name, in bytes. The longest in the
// origin-asn database is about 200, and almost all are under 60.
const maxOwner = 100

// DB holds both databases. It is immutable and safe for concurrent use. A
// nil DB knows nothing.
type DB struct {
	asn, country *maxminddb.Reader
}

type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Owner  string `maxminddb:"autonomous_system_organization"`
}

type countryRecord struct {
	Code string `maxminddb:"country_code"`
}

// Open reads the two files' metadata and returns a DB that keeps their
// contents. They are held in memory rather than mapped: an SD card that
// fails to read a mapped page would kill the process.
func Open(asn, country []byte) (*DB, error) {
	a, err := open(asn)
	if err != nil {
		return nil, fmt.Errorf("network owners: %w", err)
	}
	c, err := open(country)
	if err != nil {
		return nil, fmt.Errorf("countries: %w", err)
	}
	return &DB{asn: a, country: c}, nil
}

func open(b []byte) (*maxminddb.Reader, error) {
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		return nil, err
	}
	// Lookups of an address family that the file does not hold fail.
	if r.Metadata.IPVersion != 6 {
		return nil, errors.New("the database does not hold IPv6 addresses")
	}
	return r, nil
}

// maxNetworks bounds the checks. The real databases describe about 900,000
// networks each, in trees of about 1.2 million nodes. Tests lower it.
var maxNetworks = 10_000_000

// MinNetworks is the least a real database describes. A valid file with
// fewer is about something else.
const MinNetworks = 100_000

// CheckASN reads every record of a downloaded database of network owners
// and returns how many networks have one. It fails on a damaged record.
// For the real file it takes about 0.8 s on a Pi 4.
func CheckASN(b []byte) (int, error) {
	return count(b, func(r maxminddb.Result) (bool, error) {
		var v asnRecord
		err := r.Decode(&v)
		return v.Number != 0, err
	})
}

// CheckCountry is CheckASN for the database of countries.
func CheckCountry(b []byte) (int, error) {
	return count(b, func(r maxminddb.Result) (bool, error) {
		var v countryRecord
		err := r.Decode(&v)
		return isCountry(v.Code), err
	})
}

// count walks every branch of the file's search tree, those that end
// without a record included, and counts the networks useful says are. A
// tree of N nodes has at most N+1 branches. A file whose nodes share
// branches can have up to 2^128 in a few hundred bytes, whether or not they
// end in a record, so the walk stops at N+1 (TestCheck).
func count(b []byte, useful func(maxminddb.Result) (bool, error)) (int, error) {
	r, err := open(b)
	if err != nil {
		return 0, err
	}
	limit := min(r.Metadata.NodeCount+1, uint(maxNetworks))
	n, all := 0, uint(0)
	for res := range r.Networks(maxminddb.IncludeNetworksWithoutData()) {
		if all++; all > limit {
			return 0, fmt.Errorf("more than %d networks: the search tree is not a tree", limit)
		}
		if !res.Found() {
			if err := res.Err(); err != nil {
				return 0, err
			}
			continue
		}
		ok, err := useful(res)
		if err != nil {
			return 0, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// Lookup returns what is known about the network of a, or nil. The caller
// decides which addresses may be looked up at all (intel.IsPublic): the
// home's own must not be labelled with the owner's provider.
func (d *DB) Lookup(a netip.Addr) *event.Remote {
	if d == nil || !a.IsValid() {
		return nil
	}
	a = a.Unmap().WithZone("") // the databases list IPv4 addresses as such
	var as asnRecord
	var co countryRecord
	// An error means a damaged record, which then says nothing.
	if d.asn.Lookup(a).Decode(&as) != nil {
		as = asnRecord{}
	}
	if d.country.Lookup(a).Decode(&co) != nil || !isCountry(co.Code) {
		co = countryRecord{}
	}
	if as.Number == 0 {
		as.Owner = "" // not announced
	}
	out := event.Remote{ASN: as.Number, Owner: intel.Clean(as.Owner, maxOwner), Country: co.Code}
	if out == (event.Remote{}) {
		return nil
	}
	return &out
}

// isCountry reports an ISO 3166 code of two capital letters. ZZ stands for
// an unknown country.
func isCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z' && s != "ZZ"
}
