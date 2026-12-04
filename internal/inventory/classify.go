package inventory

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Device classes (SPEC section 7).
const (
	ClassIoT      = "iot"
	ClassComputer = "computer"
	ClassPhone    = "phone"
	ClassNetwork  = "network"
	ClassUnknown  = "unknown"
)

var classes = []string{ClassIoT, ClassComputer, ClassPhone, ClassNetwork, ClassUnknown}

//go:embed classes.yaml
var defaultRules []byte

// Classifier is the deterministic rule table of SPEC section 7: no LLM,
// first match wins, unknown stays unknown.
type Classifier struct {
	rules []classRule
}

type classRule struct {
	Class           string   `yaml:"class"`
	Vendor          []string `yaml:"vendor"`
	DHCPVendorClass []string `yaml:"dhcp_vendor_class"`
	DHCPFingerprint []string `yaml:"dhcp_fingerprint"`
	Services        []string `yaml:"services"`
	Maker           []string `yaml:"maker"`
	Model           []string `yaml:"model"`
	Hostname        []string `yaml:"hostname"`
}

// Facts are what classification looks at.
type Facts struct {
	Vendor          string
	DHCPVendorClass string
	DHCPFingerprint string
	Services        []string
	Maker, Model    string // as the device announces them
	Hostname        string
}

// DefaultClassifier returns the embedded rule table.
func DefaultClassifier() *Classifier {
	c, err := ParseClassifier(defaultRules)
	if err != nil {
		panic("inventory: embedded classes.yaml: " + err.Error()) // covered by a test
	}
	return c
}

// ParseClassifier parses a rule table, strictly: unknown keys, unknown
// classes and rules without conditions are errors.
func ParseClassifier(data []byte) (*Classifier, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var rules []classRule
	if err := dec.Decode(&rules); err != nil {
		return nil, err
	}
	var errs []error
	for i, r := range rules {
		if !slices.Contains(classes, r.Class) || r.Class == ClassUnknown {
			errs = append(errs, fmt.Errorf("rule %d: class %q is not one of iot, computer, phone, network", i, r.Class))
		}
		if len(r.Vendor)+len(r.DHCPVendorClass)+len(r.DHCPFingerprint)+len(r.Services)+len(r.Maker)+len(r.Model)+len(r.Hostname) == 0 {
			errs = append(errs, fmt.Errorf("rule %d (%s): no conditions", i, r.Class))
		}
		for j := range r.Vendor {
			rules[i].Vendor[j] = strings.ToLower(r.Vendor[j])
		}
		for j := range r.DHCPVendorClass {
			rules[i].DHCPVendorClass[j] = strings.ToLower(r.DHCPVendorClass[j])
		}
		for j := range r.Services {
			rules[i].Services[j] = strings.ToLower(r.Services[j])
		}
		for j := range r.Maker {
			rules[i].Maker[j] = strings.ToLower(r.Maker[j])
		}
		for j := range r.Model {
			rules[i].Model[j] = strings.ToLower(r.Model[j])
		}
		for j := range r.Hostname {
			rules[i].Hostname[j] = strings.ToLower(r.Hostname[j])
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Classifier{rules: rules}, nil
}

// Classify returns the class of the first matching rule, or unknown.
func (c *Classifier) Classify(f Facts) string {
	vendor, vclass := strings.ToLower(f.Vendor), strings.ToLower(f.DHCPVendorClass)
	maker, model, host := strings.ToLower(f.Maker), strings.ToLower(f.Model), strings.ToLower(f.Hostname)
	services := make([]string, len(f.Services))
	for i, s := range f.Services {
		services[i] = strings.ToLower(s)
	}
	for _, r := range c.rules {
		if len(r.Vendor) > 0 && (vendor == "" || !slices.ContainsFunc(r.Vendor, func(v string) bool { return strings.Contains(vendor, v) })) {
			continue
		}
		if len(r.DHCPVendorClass) > 0 && (vclass == "" || !slices.ContainsFunc(r.DHCPVendorClass, func(p string) bool { return strings.HasPrefix(vclass, p) })) {
			continue
		}
		if len(r.DHCPFingerprint) > 0 && !slices.Contains(r.DHCPFingerprint, f.DHCPFingerprint) {
			continue
		}
		if len(r.Services) > 0 && !slices.ContainsFunc(r.Services, func(s string) bool { return slices.Contains(services, s) }) {
			continue
		}
		if len(r.Maker) > 0 && !slices.Contains(r.Maker, maker) {
			continue
		}
		if len(r.Model) > 0 && (model == "" || !slices.ContainsFunc(r.Model, func(p string) bool { return strings.HasPrefix(model, p) })) {
			continue
		}
		if len(r.Hostname) > 0 && (host == "" || !slices.ContainsFunc(r.Hostname, func(p string) bool { return strings.HasPrefix(host, p) })) {
			continue
		}
		return r.Class
	}
	return ClassUnknown
}
