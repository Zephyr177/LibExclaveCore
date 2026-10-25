package libexclavecore

import "testing"

func TestRankProcNetSocket(t *testing.T) {
	const (
		source   = "0100007F:3039"
		dest     = "08080808:0035"
		zeroAddr = "00000000:3039"
	)

	tests := []struct {
		name      string
		udp       bool
		local     string
		remote    string
		zeroAddrs []string
		want      int
	}{
		{
			name:   "TCP exact four-tuple",
			local:  source,
			remote: dest,
			want:   3,
		},
		{
			name:   "TCP rejects source-only match",
			local:  source,
			remote: "01010101:01BB",
		},
		{
			name:   "UDP accepts source-only match",
			udp:    true,
			local:  source,
			remote: "00000000:0000",
			want:   2,
		},
		{
			name:      "UDP accepts wildcard local address",
			udp:       true,
			local:     zeroAddr,
			remote:    "00000000:0000",
			zeroAddrs: []string{zeroAddr},
			want:      1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rankProcNetSocket(test.udp, source, dest, test.local, test.remote, test.zeroAddrs); got != test.want {
				t.Fatalf("rankProcNetSocket() = %d, want %d", got, test.want)
			}
		})
	}
}
