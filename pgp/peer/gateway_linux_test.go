package peer

import "testing"

func TestParseHexLE(t *testing.T) {
// 169.254.0.1 little-endian hex as printed in /proc/net/route
v, ok := parseHexLE("0100FEA9")
if !ok || v != 0xA9FE0001 {
t.Fatalf("parseHexLE failed: %x %v", v, ok)
}
if _, ok := parseHexLE("zzzzzzzz"); ok {
t.Fatal("non-hex accepted")
}
if _, ok := parseHexLE("0102"); ok {
t.Fatal("short string accepted")
}
}
