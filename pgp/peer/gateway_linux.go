//go:build linux || android

package peer

import (
"encoding/binary"
"net/netip"
"os"
"strings"
)

// platformGateway finds the IPv4 default-route gateway without any external
// process or privileged socket. It reads /proc/net/route, which is world
// readable on every Linux distribution and on Android (unprivileged apps can
// read it; only the destination masks are visible, which is all we need).
//
// A row is the "default" route when its Destination field is 0.0.0.0 and its
// Mask field is 0.0.0.0. The Gateway column is little-endian encoded hex text.
func platformGateway() string {
data, err := os.ReadFile("/proc/net/route")
if err != nil {
return ""
}
for _, line := range strings.Split(string(data), "\n") {
fields := strings.Fields(line)
// Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
if len(fields) < 8 {
continue
}
dst, ok1 := parseHexLE(fields[1])
gw, ok3 := parseHexLE(fields[2])
mask, ok2 := parseHexLE(fields[7])
if !ok1 || !ok2 || !ok3 {
continue
}
if dst != 0 || mask != 0 || gw == 0 {
continue
}
a := netip.AddrFrom4([4]byte{byte(gw), byte(gw >> 8), byte(gw >> 16), byte(gw >> 24)})
if a.IsLoopback() || a.IsUnspecified() {
continue
}
return a.String()
}
return ""
}

func parseHexLE(s string) (uint32, bool) {
if len(s) != 8 {
return 0, false
}
var raw [4]byte
for i := 0; i < 4; i++ {
hi, ok1 := hexDigit(s[i*2])
lo, ok2 := hexDigit(s[i*2+1])
if !ok1 || !ok2 {
return 0, false
}
raw[i] = hi<<4 | lo
}
return binary.LittleEndian.Uint32(raw[:]), true
}

func hexDigit(c byte) (byte, bool) {
switch {
case c >= '0' && c <= '9':
return c - '0', true
case c >= 'a' && c <= 'f':
return c - 'a' + 10, true
case c >= 'A' && c <= 'F':
return c - 'A' + 10, true
}
return 0, false
}
