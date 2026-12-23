package agent

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An open intent covers a chain on its own host only. 10.0.0.1 is also a
// substring of 10.0.0.10, and shop.test of myshop.test.
func TestOpenIntentCoversChainOnWholeHostOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		host, intentHost string
		covered          bool
	}{
		"same IP":              {"10.0.0.1", "http://10.0.0.1/", true},
		"same IP with a port":  {"10.0.0.1", "10.0.0.1:8080", true},
		"same IP, end of text": {"10.0.0.1", "10.0.0.1.", true},
		"longer IP":            {"10.0.0.1", "http://10.0.0.10/", false},
		"IP with a prefix":     {"10.0.0.1", "http://110.0.0.1/", false},
		"same name":            {"shop.test", "https://shop.test/a", true},
		"longer name":          {"shop.test", "https://myshop.test/a", false},
		"name as a prefix":     {"shop.test", "https://shop.test.other.example/a", false},
		"same IPv6":            {"2001:db8::1", "http://[2001:db8::1]:8080/", true},
		"longer IPv6":          {"2001:db8::1", "http://[2001:db8::10]/", false},
	} {
		t.Run(name, func(t *testing.T) {
			findings := []*db.Node{makeTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{
				"summary": "Arbitrary file read", "vulnclass": "lfi", "host": tc.host,
			})}
			intents := []*db.Node{makeTestNode(t, 20, db.KindIntent, "open", map[string]any{
				"summary": fmt.Sprintf("Read .env on %s", tc.intentHost),
			})}
			offered := func(open []*db.Node) bool {
				return slices.ContainsFunc(perceiveUnlockedChains(nil, findings, open, nil, chainHistory{}), func(c UnlockedChain) bool {
					return c.RuleID == "lfi_to_secret_or_rce" && c.Host == tc.host
				})
			}
			if !offered(nil) {
				t.Fatal("chain not offered with no open intent")
			}
			if got := !offered(intents); got != tc.covered {
				t.Errorf("finding on %s, intent on %s: covered = %v, want %v", tc.host, tc.intentHost, got, tc.covered)
			}

			// The same check for a required capability.
			seeks := makeTestNode(t, 21, db.KindIntent, "open", map[string]any{
				"summary": fmt.Sprintf("forge_session for admin_panel on %s", tc.intentHost),
			})
			r := capRef{id: 2, cap: capabilityPayload{Holder: "admin", Verb: "forge_session", Object: "admin_panel"}}
			if got := intentSeeksCapability(seeks, r, tc.host); got != tc.covered {
				t.Errorf("capability on %s, intent on %s: seeks = %v, want %v", tc.host, tc.intentHost, got, tc.covered)
			}
		})
	}
}
