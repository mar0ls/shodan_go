package shodan_test

import (
	"encoding/json"
	"slices"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

func TestVulnSetKeepsShodanShapeAndDetails(t *testing.T) {
	for _, in := range []string{
		`["CVE-2019-1","CVE-2021-2"]`,
		`{"CVE-2019-1":{"cvss":9.8,"verified":true},"CVE-2021-2":{"cvss":"5.0","verified":false}}`,
	} {
		var v shodan.VulnSet
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatalf("Unmarshal(%s) error = %v", in, err)
		}
		if got, want := v.IDs(), []string{"CVE-2019-1", "CVE-2021-2"}; !slices.Equal(got, want) {
			t.Errorf("IDs() = %v, want %v", got, want)
		}
		out, err := json.Marshal(v)
		if err != nil || string(out) != in {
			t.Errorf("Marshal = %s, %v; want %s", out, err, in)
		}
	}
}
