package peer

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"net/netip"
	"unsafe"
)

var getBestRoute = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute")

func platformGateway() string {
	// MIB_IPFORWARDROW contains fourteen DWORDs. Query the route table locally.
	var row [14]uint32
	status, _, _ := getBestRoute.Call(0x01010101, 0, uintptr(unsafe.Pointer(&row[0])))
	if status != 0 {
		return ""
	}
	var ip [4]byte
	binary.LittleEndian.PutUint32(ip[:], row[3])
	a := netip.AddrFrom4(ip)
	if !a.IsPrivate() {
		return ""
	}
	return a.String()
}
