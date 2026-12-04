package inventory

import (
	"bytes"
	"testing"
	"unicode"
)

// FuzzLoadOUICSV: oui.csv sits in data_dir today and will be downloaded by
// feed sync (M4), so its parser gets the same treatment as packet parsers.
func FuzzLoadOUICSV(f *testing.F) {
	f.Add([]byte("Registry,Assignment,Organization Name,Organization Address\nMA-L,02AA01,Example Devices Inc.,1 Example Road\n"))
	f.Add([]byte("Registry,Assignment,Organization Name\nMA-L,0A0B0C,\"Quoted, \"\"Name\"\"\",x\nMA-M,0A0B0C1,Medium,\n"))
	f.Add([]byte("Registry,Assignment\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := LoadOUICSV(bytes.NewReader(b))
		if err != nil {
			return
		}
		for _, v := range o.m {
			if len([]rune(v)) > maxVendorLen {
				t.Fatalf("vendor too long: %d runes", len([]rune(v)))
			}
			for _, r := range v {
				if unicode.IsControl(r) {
					t.Fatalf("control character in vendor %q", v)
				}
			}
		}
	})
}

// FuzzClassify checks classification never panics on any facts.
func FuzzClassify(f *testing.F) {
	f.Add("Espressif Inc.", "udhcp 1.36.1", "1,3,6", "_googlecast._tcp", "AppleTV6,2")
	f.Fuzz(func(t *testing.T, vendor, vclass, fp, svc, model string) {
		c := DefaultClassifier().Classify(Facts{Vendor: vendor, DHCPVendorClass: vclass, DHCPFingerprint: fp, Services: []string{svc}, Maker: vendor, Model: model})
		if c == "" {
			t.Fatal("empty class")
		}
	})
}
