package config

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Traffic configures the traffic history (SPEC section 12) and the owner's
// table of known services (SPEC section 6).
type Traffic struct {
	// Enabled turns the history off when false. Absent means on.
	Enabled *bool `yaml:"enabled"`
	// Services maps a kind (video, audio, call, download, upload) to host
	// names whose traffic is of that kind, their subdomains included.
	// Absent means DefaultServices; empty means none.
	Services map[string][]string `yaml:"services"`
}

// On reports whether the traffic history is kept.
func (t Traffic) On() bool { return t.Enabled == nil || *t.Enabled }

// DefaultServices are host names that serve one kind of traffic only, each
// checked against a source (DECISIONS.md D-127). A domain that also serves
// images, scripts or an API is not listed; only its media hosts are.
var DefaultServices = map[string][]string{
	"video": {
		"googlevideo.com",           // YouTube
		"hls-svod.itunes.apple.com", // Apple TV
		"hulustream.com",            // Hulu
		"media.dssott.com",          // Disney+, and Hulu on it
		"nflxvideo.net",             // Netflix
		"pv-cdn.net",                // Prime Video
		"ttvnw.net",                 // Twitch
		"v.redd.it",                 // Reddit
		"video.twimg.com",           // X
	},
	"audio": {
		"audio-ak-spotify-com.akamaized.net", // Spotify
		"audio-ak.spotifycdn.com",
		"audio-cf.spotifycdn.com",
		"audio-fa.scdn.co",
		"audio4-fa.scdn.co",
		"cf-hls-media.sndcdn.com", // SoundCloud
		"cf-media.sndcdn.com",
		"playback.media-streaming.soundcloud.cloud",
	},
	"call": {
		"discord.media",        // Discord voice and video
		"meet.turns.goog",      // Google Meet, personal accounts
		"workspace.turns.goog", // Google Meet, Workspace accounts
	},
	"download": {
		"appldnld.apple.com", // Apple's system updates
		"swcdn.apple.com",
		"updates-http.cdn-apple.com",
		"updates.cdn-apple.com",
		"dl.delivery.mp.microsoft.com", // Windows Update and Microsoft Store
		"windowsupdate.com",
		"assets1.xboxlive.com", // games: Xbox, Epic, PlayStation, Steam
		"assets2.xboxlive.com",
		"download.epicgames.com",
		"epicgames-download1.akamaized.net",
		"gs2.ww.prod.dl.playstation.net",
		"steamcontent.com",
	},
}

// ServiceKinds are the kinds traffic.services may name. text_stream comes
// only from a media type.
var ServiceKinds = []string{"video", "audio", "call", "download", "upload"}

const maxServices = 1000

func (t *Traffic) applyDefaults() {
	if t.Services == nil {
		t.Services = map[string][]string{}
		for k, v := range DefaultServices {
			t.Services[k] = slices.Clone(v)
		}
	}
	for k, names := range t.Services {
		for i, n := range names {
			names[i] = strings.Trim(strings.ToLower(strings.TrimSpace(n)), ".")
		}
		t.Services[k] = names
	}
}

// hostName is a DNS name of two labels or more.
var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validateTraffic(t Traffic, bad func(key, format string, args ...any)) {
	seen := map[string]string{}
	total := 0
	for _, kind := range slices.Sorted(maps.Keys(t.Services)) {
		key := "traffic.services." + kind
		if !slices.Contains(ServiceKinds, kind) {
			bad(key, "unknown kind; use one of %s", strings.Join(ServiceKinds, ", "))
			continue
		}
		for _, n := range t.Services[kind] {
			total++
			switch {
			case len(n) > 253 || !hostName.MatchString(n):
				bad(key, "%q is not a host name of two labels or more", n)
			case seen[n] != "":
				bad(key, "%q is also under %s", n, seen[n])
			default:
				seen[n] = kind
			}
		}
	}
	if total > maxServices {
		bad("traffic.services", "%d names; at most %d", total, maxServices)
	}
}
