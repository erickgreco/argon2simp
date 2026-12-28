package argon2simp

// * Params holds the Argon2id settings used to create a hash.
type Params struct {
	Time    uint32 // * Passes over the memory
	Memory  uint32 // * In KiB
	Threads uint8
	SaltLen uint32 // * In bytes
	KeyLen  uint32 // * In bytes
}

/*
* DefaultParams is the second recommended option of RFC 9106 Section 4, practical for web server.

* https://www.rfc-editor.org/rfc/rfc9106.html#section-4

! Do not modify it at runtime: copy it and change the copy.
*/
var DefaultParams = &Params{
	Time:    3,
	Memory:  64 * 1024,
	Threads: 4,
	SaltLen: 16,
	KeyLen:  32,
}

// ! These limits stop a tampered hash from exhausting the server's memory or CPU.
const (
	maxTime    = 10
	maxMemory  = 256 * 1024 // * In KiB:256 MiB
	maxThreads = 16
	minSaltLen = 8
	maxSaltLen = 64
	minKeyLen  = 16
	maxKeyLen  = 64
)

func (p *Params) valid() bool {
	return p != nil &&
		p.Time >= 1 && p.Time <= maxTime &&
		p.Threads >= 1 && p.Threads <= maxThreads &&
		// * RFC 9106 requires at least 8 KiB of memory per thread.
		p.Memory >= 8*uint32(p.Threads) && p.Memory <= maxMemory &&
		p.SaltLen >= minSaltLen && p.SaltLen <= maxSaltLen &&
		p.KeyLen >= minKeyLen && p.KeyLen <= maxKeyLen
}
