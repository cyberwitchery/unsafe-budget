package dep

import "unsafe"

func Third(v []byte) byte {
	p := unsafe.Pointer(&v[0])
	q := unsafe.Pointer(uintptr(p) + 2)
	return *(*byte)(unsafe.Pointer(uintptr(q)))
}
