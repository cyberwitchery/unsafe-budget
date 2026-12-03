package geiger

import (
	"unsafe"

	"example.com/dep"
	"example.com/geiger/inner"
)

func First(v []byte) byte {
	return *(*byte)(unsafe.Pointer(&v[0]))
}

func Sum(v []byte) byte {
	return First(v) + inner.Second(v) + dep.Third(v)
}
