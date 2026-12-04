package inventory

import (
	"strings"
	"testing"
)

func TestEmbeddedRulesParse(t *testing.T) {
	c := DefaultClassifier()
	if len(c.rules) < 5 {
		t.Fatalf("%d rules", len(c.rules))
	}
}

func TestClassify(t *testing.T) {
	c := DefaultClassifier()
	cases := []struct {
		about string
		f     Facts
		want  string
	}{
		{"nothing known", Facts{}, ClassUnknown},
		{"Windows DHCP", Facts{DHCPVendorClass: "MSFT 5.0"}, ClassComputer},
		{"Android DHCP", Facts{DHCPVendorClass: "android-dhcp-14"}, ClassPhone},
		{"Android TV: cast receiver first", Facts{DHCPVendorClass: "android-dhcp-12", Services: []string{"_googlecast._tcp"}}, ClassIoT},
		{"Mac: computer service beats AirPlay", Facts{Services: []string{"_airplay._tcp", "_rfb._tcp"}}, ClassComputer},
		{"Apple TV: AirPlay only", Facts{Services: []string{"_airplay._tcp", "_companion-link._tcp"}}, ClassIoT},
		{"printer", Facts{Services: []string{"_IPP._tcp"}}, ClassIoT},
		{"router by UPnP", Facts{Services: []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}, ClassNetwork},
		{"vendor, any case", Facts{Vendor: "ESPRESSIF INC."}, ClassIoT},
		{"busybox DHCP client", Facts{DHCPVendorClass: "udhcp 1.36.1"}, ClassIoT},
		{"vendor Ubiquiti", Facts{Vendor: "Ubiquiti Inc"}, ClassNetwork},
		{"Android phone: Quick Share", Facts{Hostname: "Android_0A1B2C3D", Services: []string{"_FC9F5ED42C8A._tcp"}}, ClassPhone},
		{"Android phone that also plays media", Facts{Hostname: "Android_0A1B2C3D", Services: []string{"_FC9F5ED42C8A._tcp", "urn:schemas-upnp-org:device:MediaRenderer:1"}}, ClassPhone},
		{"Android alone may be a TV box", Facts{Hostname: "Android_0A1B2C3D"}, ClassUnknown},
		{"Quick Share on a Windows PC", Facts{Hostname: "DESKTOP-AB12CD3", Services: []string{"_FC9F5ED42C8A._tcp"}}, ClassComputer},
		{"Quick Share alone", Facts{Services: []string{"_FC9F5ED42C8A._tcp"}}, ClassUnknown},
		{"Android TV by its remote control", Facts{DHCPVendorClass: "android-dhcp-12", Services: []string{"_androidtvremote2._tcp"}}, ClassIoT},
		{"Windows by its default name", Facts{Hostname: "Laptop-EF45GH6Z"}, ClassComputer},
		{"an IoT vendor's device with such a name", Facts{Hostname: "DESKTOP-AB12CD3", Vendor: "Tuya Smart Inc."}, ClassIoT},
		{"ecobee without HomeKit", Facts{Services: []string{"_ecobee._tcp"}}, ClassIoT},
		{"DIAL by its service type", Facts{Services: []string{"urn:dial-multiscreen-org:service:dial:1"}}, ClassIoT},
		{"Govee", Facts{Vendor: "Shenzhen Intellirocks Tech. Co. Ltd."}, ClassIoT},
		{"TCL's televisions", Facts{Vendor: "TTE Corporation"}, ClassIoT},
		{"provider's gateway", Facts{Services: []string{"urn:schemas-upnp-org:device:X1BroadbandGateway:1"}}, ClassNetwork},
	}
	for _, tc := range cases {
		if got := c.Classify(tc.f); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.about, got, tc.want)
		}
	}
}

func TestRuleTableIsStrict(t *testing.T) {
	for in, want := range map[string]string{
		"- class: toaster\n  vendor: [x]\n": "toaster",
		"- class: iot\n":                    "no conditions",
		"- class: unknown\n  vendor: [x]\n": "unknown",
		"- class: iot\n  vendr: [x]\n":      "vendr",
	} {
		if _, err := ParseClassifier([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error mentioning %q", in, err, want)
		}
	}
}

func TestLoadOUICSV(t *testing.T) {
	// The IEEE MA-L format, with made-up assignments.
	csv := "Registry,Assignment,Organization Name,Organization Address\n" +
		"MA-L,02AA01,Example Devices Inc.,1 Example Road\n" +
		"MA-L,0A0B0C,\"Quoted, Comma Ltd\",Somewhere\n" +
		"CID,02AA02,Not A MAC Block,\n" +
		"MA-M,02AA02,Wrong Length,\n" +
		"MA-L,ZZZZZZ,Bad Hex,\n"
	o, err := LoadOUICSV(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if o.Len() != 2 || o.Vendor("02:aa:01:12:34:56") != "Example Devices Inc." || o.Vendor("0a:0b:0c:00:00:01") != "Quoted, Comma Ltd" {
		t.Fatalf("table %v", o.m)
	}
	if o.Vendor("02:aa:02:00:00:00") != "" || o.Vendor("not a mac") != "" || (*OUITable)(nil).Vendor("02:aa:01:00:00:00") != "" {
		t.Fatal("unexpected vendor")
	}
	if _, err := LoadOUICSV(strings.NewReader("mac,vendor\n")); err == nil {
		t.Fatal("a non-IEEE file was accepted")
	}
	if got := cleanVendor("  Evil\x1b[31m Corp\n" + strings.Repeat("x", 300)); strings.ContainsAny(got, "\x1b\n") || len([]rune(got)) > maxVendorLen {
		t.Fatalf("vendor not cleaned: %q", got)
	}
}
