# argon2simp

[![Go Reference](https://pkg.go.dev/badge/github.com/erickgreco/argon2simp.svg)](https://pkg.go.dev/github.com/erickgreco/argon2simp)

Simple, secure Argon2id password hashing for Go.

- Secure defaults from [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)
- Standard PHC strings, compatible with other Argon2 implementations
- Constant-time verification
- Rehash detection for when you raise your settings
- Limits that stop a tampered hash from exhausting your server

## Install

```sh
go get github.com/erickgreco/argon2simp
```

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/erickgreco/argon2simp"
)

func main() {
	hash, err := argon2simp.Hash("correct horse battery staple", argon2simp.DefaultParams)
	if err != nil {
		log.Fatal(err)
	}

	ok, err := argon2simp.Verify("correct horse battery staple", hash)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(ok) // true
}
```

A wrong password returns `false, nil`. An error means the stored hash cannot be used.

## Params

| Field     | Default        | Allowed        |
| --------- | -------------- | -------------- |
| `Time`    | 3              | 1 to 10        |
| `Memory`  | 64 \* 1024 KiB | up to 256 MiB  |
| `Threads` | 4              | 1 to 16        |
| `SaltLen` | 16 bytes       | 8 to 64 bytes  |
| `KeyLen`  | 32 bytes       | 16 to 64 bytes |

`Memory` is set in KiB and must be at least 8 KiB per thread. Each call to `Hash` or `Verify` uses that much memory, so limit how many run at once.

To change a setting, copy the defaults:

```go
params := *argon2simp.DefaultParams
params.Memory = 128 * 1024 // 128 MiB

hash, err := argon2simp.Hash(password, &params)
```

## Rehashing

Old hashes keep working after you raise your settings. Upgrade them at login, once the password is verified:

```go
if ok && argon2simp.NeedsRehash(hash, &params) {
	hash, err = argon2simp.Hash(password, &params)
	// Handle err and save the new hash
}
```

## Errors

Check them with `errors.Is`:

| Error                    | Meaning                                           |
| ------------------------ | ------------------------------------------------- |
| `ErrInvalidParams`       | The params given to `Hash` are outside the limits |
| `ErrInvalidHash`         | The hash is malformed or outside the limits       |
| `ErrIncompatibleVariant` | The hash is not argon2id                          |
| `ErrIncompatibleVersion` | The hash comes from another Argon2 version        |

## License

[MIT](LICENSE)
