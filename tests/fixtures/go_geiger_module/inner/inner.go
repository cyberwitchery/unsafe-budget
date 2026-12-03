package inner

import "unsafe"

func Second(v []byte) byte {
	p := unsafe.Pointer(&v[0])
	return *(*byte)(unsafe.Pointer(uintptr(p) + 1))
}
