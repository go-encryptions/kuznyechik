// Package kuznyechik implements the Kuznyechik block cipher of GOST R 34.12-2015
// (RFC 7801) as a crypto/cipher.Block: 16-byte blocks and 32-byte keys.
//
// The implementation is table-driven: the S-box and the linear transformation
// L are folded into sixteen 256-entry tables. Table look-ups index memory with
// secret-dependent addresses, so this package is NOT constant-time.
//
// Byte order: a block or key is the byte string of RFC 7801 section 5 as it is
// written there (the first byte is the leftmost, a_15). veracrypt's
// kuznyechik.c reads the same arrays, so the two agree byte for byte.
package kuznyechik

import (
	"crypto/cipher"
	"encoding/binary"
	"strconv"
	"sync"

	"github.com/go-encryptions/gostpi"
)

// BlockSize is the Kuznyechik block size in bytes.
const BlockSize = 16

// KeySize is the only key size in bytes.
const KeySize = 32

// KeySizeError reports a key that is not 32 bytes long.
type KeySizeError int

func (k KeySizeError) Error() string {
	return "kuznyechik: invalid key size " + strconv.Itoa(int(k))
}

// pi is the substitution Pi' of RFC 7801 section 4.1.
// Streebog (RFC 6986) uses the same substitution, so the table has one home.
var pi = gostpi.Table()

// lc holds the coefficients of l (RFC 7801 section 4.2) by array position:
// position i is the RFC's a_(15-i), so lc[0] multiplies a_15. The RFC text
// prints "32*delta(a_15)" for the second term; it must be a_14 (the first term
// is a_15). The RFC section 5 vectors confirm the table below.
var lc = [16]byte{148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1}

// gmul multiplies in GF(2)[x]/(x^8+x^7+x^6+x+1).
func gmul(a, b byte) byte {
	var r byte
	for ; b != 0; b >>= 1 {
		if b&1 != 0 {
			r ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0xc3 // low byte of 0x1c3
		}
	}
	return r
}

func lfun(a *[16]byte) byte {
	var x byte
	for i, c := range lc {
		x ^= gmul(a[i], c)
	}
	return x
}

// rfun is R of the RFC: the new byte enters at position 0.
func rfun(a *[16]byte) {
	x := lfun(a)
	copy(a[1:], a[:15])
	a[0] = x
}

func lbig(a *[16]byte) {
	for i := 0; i < 16; i++ {
		rfun(a)
	}
}

// irfun is R^-1.
func irfun(a *[16]byte) {
	x := a[0]
	copy(a[:15], a[1:])
	a[15] = x
	a[15] = lfun(a)
}

func ilbig(a *[16]byte) {
	for i := 0; i < 16; i++ {
		irfun(a)
	}
}

var (
	once sync.Once
	// piInv is Pi^-1.
	piInv [256]byte
	// te[i][x] = L(S(x) at byte position i); td[i][x] = L^-1(Pi^-1(x) at i).
	te, td [16][256][2]uint64
	// rc[i] = C_(i+1) = L(Vec_128(i+1)) as two little-endian words.
	rc [32][2]uint64
)

func words(a *[16]byte) [2]uint64 {
	return [2]uint64{binary.LittleEndian.Uint64(a[:8]), binary.LittleEndian.Uint64(a[8:])}
}

func initTables() {
	for i, v := range pi {
		piInv[v] = byte(i)
	}
	for pos := 0; pos < 16; pos++ {
		for x := 0; x < 256; x++ {
			var a [16]byte
			a[pos] = pi[x]
			lbig(&a)
			te[pos][x] = words(&a)
			var b [16]byte
			b[pos] = piInv[x]
			ilbig(&b)
			td[pos][x] = words(&b)
		}
	}
	for i := range rc {
		var a [16]byte
		a[15] = byte(i + 1)
		lbig(&a)
		rc[i] = words(&a)
	}
}

// lsEnc returns L(S(x)).
func lsEnc(x1, x2 uint64) (t1, t2 uint64) {
	for i := uint(0); i < 8; i++ {
		a := &te[i][byte(x1>>(8*i))]
		b := &te[8+i][byte(x2>>(8*i))]
		t1 ^= a[0] ^ b[0]
		t2 ^= a[1] ^ b[1]
	}
	return
}

// lsDec returns L^-1(Pi^-1(x)).
func lsDec(x1, x2 uint64) (t1, t2 uint64) {
	for i := uint(0); i < 8; i++ {
		a := &td[i][byte(x1>>(8*i))]
		b := &td[8+i][byte(x2>>(8*i))]
		t1 ^= a[0] ^ b[0]
		t2 ^= a[1] ^ b[1]
	}
	return
}

// linv returns L^-1(x), using td with the S-box folded back out.
func linv(x1, x2 uint64) (t1, t2 uint64) {
	for i := uint(0); i < 8; i++ {
		a := &td[i][pi[byte(x1>>(8*i))]]
		b := &td[8+i][pi[byte(x2>>(8*i))]]
		t1 ^= a[0] ^ b[0]
		t2 ^= a[1] ^ b[1]
	}
	return
}

type block struct {
	ek [10][2]uint64 // K_1..K_10
	dk [10][2]uint64 // dk[0] = K_1; dk[i] = L^-1(K_(i+1)) for i >= 1
}

// NewCipher returns a Kuznyechik cipher.Block for a 32-byte key.
func NewCipher(key []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, KeySizeError(len(key))
	}
	once.Do(initTables)
	c := new(block)
	k := [4]uint64{
		binary.LittleEndian.Uint64(key[0:]), binary.LittleEndian.Uint64(key[8:]),
		binary.LittleEndian.Uint64(key[16:]), binary.LittleEndian.Uint64(key[24:]),
	}
	c.ek[0] = [2]uint64{k[0], k[1]}
	c.ek[1] = [2]uint64{k[2], k[3]}
	// (a1, a0) = (K_(2i-1), K_(2i)); F[k](a1, a0) = (LSX[k](a1) ^ a0, a1).
	a1, a0 := c.ek[0], c.ek[1]
	for i := 0; i < 32; i++ {
		x1, x2 := a1[0]^rc[i][0], a1[1]^rc[i][1]
		t1, t2 := lsEnc(x1, x2)
		a1, a0 = [2]uint64{t1 ^ a0[0], t2 ^ a0[1]}, a1
		if i%8 == 7 {
			c.ek[2+2*(i/8)], c.ek[3+2*(i/8)] = a1, a0
		}
	}
	c.dk[0] = c.ek[0]
	for i := 1; i < 10; i++ {
		t1, t2 := linv(c.ek[i][0], c.ek[i][1])
		c.dk[i] = [2]uint64{t1, t2}
	}
	return c, nil
}

func (c *block) BlockSize() int { return BlockSize }

// Encrypt: E = X[K10] LSX[K9] ... LSX[K1].
func (c *block) Encrypt(dst, src []byte) {
	if len(src) < BlockSize {
		panic("kuznyechik: input not full block")
	}
	if len(dst) < BlockSize {
		panic("kuznyechik: output not full block")
	}
	x1, x2 := binary.LittleEndian.Uint64(src), binary.LittleEndian.Uint64(src[8:])
	for i := 0; i < 9; i++ {
		x1, x2 = lsEnc(x1^c.ek[i][0], x2^c.ek[i][1])
	}
	binary.LittleEndian.PutUint64(dst, x1^c.ek[9][0])
	binary.LittleEndian.PutUint64(dst[8:], x2^c.ek[9][1])
}

// Decrypt keeps the state in the L^-1 domain so that each round is one table
// pass: with y = L^-1(a), a round is y' = L^-1(Pi^-1(y)) ^ L^-1(K_i).
func (c *block) Decrypt(dst, src []byte) {
	if len(src) < BlockSize {
		panic("kuznyechik: input not full block")
	}
	if len(dst) < BlockSize {
		panic("kuznyechik: output not full block")
	}
	x1, x2 := binary.LittleEndian.Uint64(src), binary.LittleEndian.Uint64(src[8:])
	y1, y2 := linv(x1, x2)
	y1 ^= c.dk[9][0]
	y2 ^= c.dk[9][1]
	for i := 8; i >= 1; i-- {
		y1, y2 = lsDec(y1, y2)
		y1 ^= c.dk[i][0]
		y2 ^= c.dk[i][1]
	}
	var o1, o2 uint64
	for i := uint(0); i < 8; i++ {
		o1 |= uint64(piInv[byte(y1>>(8*i))]) << (8 * i)
		o2 |= uint64(piInv[byte(y2>>(8*i))]) << (8 * i)
	}
	binary.LittleEndian.PutUint64(dst, o1^c.dk[0][0])
	binary.LittleEndian.PutUint64(dst[8:], o2^c.dk[0][1])
}
