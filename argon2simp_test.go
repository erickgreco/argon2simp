package argon2simp

import (
	"errors"
	"strings"
	"testing"
)

// * Hashes of "password" created by other implementations.
const (
	// * From https://github.com/P-H-C/phc-winner-argon2/blob/master/src/test.c
	referenceHash = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	// * Created with argon2-cffi (Python), using the same settings as DefaultParams.
	pythonHash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$gduXp+Z6iReEolmbyHn5V8s1EtJzmEvZfYoY/Fn/AeI"
)

func mustHash(t *testing.T, password string) string {
	t.Helper()
	encoded, err := Hash(password, DefaultParams)
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	return encoded
}

func TestHashFormat(t *testing.T) {
	encoded := mustHash(t, "secret")
	if want := "$argon2id$v=19$m=65536,t=3,p=4$"; !strings.HasPrefix(encoded, want) {
		t.Errorf("Hash() = %q, want prefix %q", encoded, want)
	}
}

func TestHashUsesRandomSalt(t *testing.T) {
	first := mustHash(t, "secret")
	second := mustHash(t, "secret")
	if first == second {
		t.Error("two hashes of the same password are equal")
	}
}

func TestHashCustomParams(t *testing.T) {
	params := *DefaultParams
	params.Memory = 32 * 1024
	params.KeyLen = 64

	encoded, err := Hash("secret", &params)
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	if ok, err := Verify("secret", encoded); !ok || err != nil {
		t.Errorf("Verify() = %v, %v, want true, nil", ok, err)
	}
}

func TestHashRejectsInvalidParams(t *testing.T) {
	tests := []struct {
		name   string
		change func(p *Params)
	}{
		{"zero time", func(p *Params) { p.Time = 0 }},
		{"huge time", func(p *Params) { p.Time = maxTime + 1 }},
		{"low memory for threads", func(p *Params) { p.Memory = 31 }},
		{"huge memory", func(p *Params) { p.Memory = maxMemory + 1 }},
		{"zero threads", func(p *Params) { p.Threads = 0 }},
		{"too many threads", func(p *Params) { p.Threads = maxThreads + 1 }},
		{"short salt", func(p *Params) { p.SaltLen = minSaltLen - 1 }},
		{"long salt", func(p *Params) { p.SaltLen = maxSaltLen + 1 }},
		{"short key", func(p *Params) { p.KeyLen = minKeyLen - 1 }},
		{"long key", func(p *Params) { p.KeyLen = maxKeyLen + 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := *DefaultParams
			tt.change(&params)
			if _, err := Hash("secret", &params); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("Hash() error = %v, want %v", err, ErrInvalidParams)
			}
		})
	}
}

func TestHashRejectsNilParams(t *testing.T) {
	if _, err := Hash("secret", nil); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("Hash() error = %v, want %v", err, ErrInvalidParams)
	}
}

func TestVerify(t *testing.T) {
	own := mustHash(t, "secret")

	tests := []struct {
		name     string
		password string
		encoded  string
		want     bool
	}{
		{"correct", "secret", own, true},
		{"wrong", "other", own, false},
		{"empty", "", own, false},
		{"reference correct", "password", referenceHash, true},
		{"reference wrong", "passwore", referenceHash, false},
		{"python correct", "password", pythonHash, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(tt.password, tt.encoded)
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Verify() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVerifyRejectsBadHashes(t *testing.T) {
	// * replace changes one part of a valid hash.
	replace := func(old, new string) string {
		if !strings.Contains(referenceHash, old) {
			t.Fatalf("referenceHash does not contain %q", old)
		}
		return strings.Replace(referenceHash, old, new, 1)
	}

	tests := []struct {
		name    string
		encoded string
		want    error
	}{
		{"empty", "", ErrInvalidHash},
		{"random text", "hello", ErrInvalidHash},
		{"only separators", "$$$$$", ErrIncompatibleVariant},
		{"argon2i", replace("argon2id", "argon2i"), ErrIncompatibleVariant},
		{"version 16", replace("v=19", "v=16"), ErrIncompatibleVersion},
		{"unreadable version", replace("v=19", "v=x"), ErrInvalidHash},
		{"4 GiB of memory", replace("m=65536", "m=4194304"), ErrInvalidHash},
		{"memory overflows uint32", replace("m=65536", "m=99999999999"), ErrInvalidHash},
		{"zero memory", replace("m=65536", "m=0"), ErrInvalidHash},
		{"zero time", replace("t=2", "t=0"), ErrInvalidHash},
		{"huge time", replace("t=2", "t=4294967295"), ErrInvalidHash},
		{"zero threads", replace("p=1", "p=0"), ErrInvalidHash},
		{"too many threads", replace("p=1", "p=255"), ErrInvalidHash},
		{"trailing params", replace("p=1", "p=1,x=2"), ErrInvalidHash},
		{"short salt", replace("c29tZXNhbHQ", "c29t"), ErrInvalidHash},
		{"salt is not base64", replace("c29tZXNhbHQ", "!!!!"), ErrInvalidHash},
		{"key is not base64", replace("CTFhFdXPJO1a", "!!!!"), ErrInvalidHash},
		{"empty key", replace("CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", ""), ErrInvalidHash},
		{"trailing newline", referenceHash + "\n", ErrInvalidHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, err := Verify("password", tt.encoded)
			if ok {
				t.Error("Verify() = true, want false")
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("Verify() error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestNeedsRehash(t *testing.T) {
	own := mustHash(t, "secret")

	tests := []struct {
		name    string
		encoded string
		want    bool
	}{
		{"current params", own, false},
		{"less memory", strings.Replace(own, "m=65536", "m=32768", 1), true},
		{"more memory", strings.Replace(own, "m=65536", "m=131072", 1), false},
		{"less time", strings.Replace(own, "t=3", "t=2", 1), true},
		{"fewer threads", strings.Replace(own, "p=4", "p=1", 1), false},
		{"invalid hash", "hello", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NeedsRehash(tt.encoded, DefaultParams); got != tt.want {
				t.Errorf("NeedsRehash() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNeedsRehashNilParams(t *testing.T) {
	if !NeedsRehash(referenceHash, nil) {
		t.Errorf("NeedsRehash() = false, want true")
	}
}

// * No input may cause a panic, and every accepted hash must be canonical.
func FuzzDecode(f *testing.F) {
	f.Add(referenceHash)
	f.Add("$$$$$")
	f.Fuzz(func(t *testing.T, encoded string) {
		params, salt, key, err := decode(encoded)
		if err == nil && encode(params, salt, key) != encoded {
			t.Errorf("decode accepted a non-canonical hash: %q", encoded)
		}
	})
}

func BenchmarkHash(b *testing.B) {
	for b.Loop() {
		if _, err := Hash("secret", DefaultParams); err != nil {
			b.Fatal(err)
		}
	}
}
