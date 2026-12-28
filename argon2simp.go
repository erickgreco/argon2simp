/*
Package argon2simp hashes and verifies passwords with Argon2id.

Every hash is a PHC string that carries its own salt and settings:

	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<key>
*/
package argon2simp

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

var (
	// * The hash is malformed or its settings are outside the allowed limits.
	ErrInvalidHash = errors.New("argon2simp: invalid hash")

	// * The hash is not argon2id.
	ErrIncompatibleVariant = errors.New("argon2simp: incompatible argon2 variant")

	// * The hash comes from another Argon2 version.
	ErrIncompatibleVersion = errors.New("argon2simp: incompatible argon2 version")

	// * The settings given to Hash are outside the allowed limits.
	ErrInvalidParams = errors.New("argon2simp: invalid params")
)

// * Hash returns the PHC string for password. Each call uses a new random salt.
func Hash(password string, params *Params) (string, error) {
	if !params.valid() {
		return "", ErrInvalidParams
	}

	salt := make([]byte, params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("argon2simp: generating salt: %w", err)
	}

	return encode(params, salt, deriveKey(password, salt, params)), nil
}

// * Verify reports whether password matches encoded. A wrong password is not an error.
func Verify(password, encoded string) (bool, error) {
	params, salt, key, err := decode(encoded)
	if err != nil {
		return false, err
	}

	// ! Constant time only; never use == or bytes.Equal here.
	return subtle.ConstantTimeCompare(deriveKey(password, salt, params), key) == 1, nil
}

/*
NeedsRehash reports whether encoded is weaker than params, or not a valid hash.

It also returns true if params is nil, so that the following Hash call returns ErrInvalidParams.

Call it after a successful Verify, while the password is still available.
*/
func NeedsRehash(encoded string, params *Params) bool {
	current, _, _, err := decode(encoded)
	if err != nil || params == nil {
		return true
	}

	// ? Threads is skipped on purpose: fewer threads do not weaken the hash.
	return current.Time < params.Time ||
		current.Memory < params.Memory ||
		current.SaltLen < params.SaltLen ||
		current.KeyLen < params.KeyLen
}

func deriveKey(password string, salt []byte, p *Params) []byte {
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
}
