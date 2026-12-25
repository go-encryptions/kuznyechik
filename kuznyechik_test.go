package kuznyechik

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/go-encryptions/blocktest"
)

// Botan's src/tests/data/block/kuznyechik.vec: the RFC 7801 vector and 64
// random ones from Markku-Juhani Saarinen's 8-bit implementation.
func TestBotanVectors(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-kuznyechik.vec", 65)
}

// Differential corpus produced by internal/genbotan from the installed
// `botan cipher` (Kuznyechik/CBC/NoPadding with a zero IV on one block).
func TestBotanDifferential(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-diff.vec", 500)
}

// RFC 7801 section 5.5 and 5.6.
func TestRFC7801(t *testing.T) {
	key := blocktest.Unhex(t, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	pt := blocktest.Unhex(t, "1122334455667700ffeeddccbbaa9988")
	ct := blocktest.Unhex(t, "7f679d90bebc24305a468d42b9d4edcd")
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 16)
	c.Encrypt(got, pt)
	if !bytes.Equal(got, ct) {
		t.Fatalf("encrypt = %x, want %x", got, ct)
	}
	c.Decrypt(got, ct)
	if !bytes.Equal(got, pt) {
		t.Fatalf("decrypt = %x, want %x", got, pt)
	}
}

// RFC 7801 section 5.1 (S), 5.2 (R) and 5.3 (L).
func TestRFC7801Transformations(t *testing.T) {
	once.Do(initTables)
	for _, v := range [][2]string{
		{"ffeeddccbbaa99881122334455667700", "b66cd8887d38e8d77765aeea0c9a7efc"},
		{"b66cd8887d38e8d77765aeea0c9a7efc", "559d8dd7bd06cbfe7e7b262523280d39"},
		{"559d8dd7bd06cbfe7e7b262523280d39", "0c3322fed531e4630d80ef5c5a81c50b"},
		{"0c3322fed531e4630d80ef5c5a81c50b", "23ae65633f842d29c5df529c13f5acda"},
	} {
		in := blocktest.Unhex(t, v[0])
		for i := range in {
			in[i] = pi[in[i]]
		}
		if hex.EncodeToString(in) != v[1] {
			t.Errorf("S(%s) = %x, want %s", v[0], in, v[1])
		}
		for i := range in {
			in[i] = piInv[in[i]]
		}
		if hex.EncodeToString(in) != v[0] {
			t.Errorf("S^-1 does not invert S on %s", v[0])
		}
	}
	for _, v := range [][2]string{
		{"00000000000000000000000000000100", "94000000000000000000000000000001"},
		{"94000000000000000000000000000001", "a5940000000000000000000000000000"},
		{"a5940000000000000000000000000000", "64a59400000000000000000000000000"},
		{"64a59400000000000000000000000000", "0d64a594000000000000000000000000"},
	} {
		var a [16]byte
		copy(a[:], blocktest.Unhex(t, v[0]))
		rfun(&a)
		if hex.EncodeToString(a[:]) != v[1] {
			t.Errorf("R(%s) = %x, want %s", v[0], a, v[1])
		}
		irfun(&a)
		if hex.EncodeToString(a[:]) != v[0] {
			t.Errorf("R^-1 does not invert R on %s", v[0])
		}
	}
	for _, v := range [][2]string{
		{"64a59400000000000000000000000000", "d456584dd0e3e84cc3166e4b7fa2890d"},
		{"d456584dd0e3e84cc3166e4b7fa2890d", "79d26221b87b584cd42fbc4ffea5de9a"},
		{"79d26221b87b584cd42fbc4ffea5de9a", "0e93691a0cfc60408b7b68f66b513c13"},
		{"0e93691a0cfc60408b7b68f66b513c13", "e6a8094fee0aa204fd97bcb0b44b8580"},
	} {
		var a [16]byte
		copy(a[:], blocktest.Unhex(t, v[0]))
		lbig(&a)
		if hex.EncodeToString(a[:]) != v[1] {
			t.Errorf("L(%s) = %x, want %s", v[0], a, v[1])
		}
		ilbig(&a)
		if hex.EncodeToString(a[:]) != v[0] {
			t.Errorf("L^-1 does not invert L on %s", v[0])
		}
	}
}

// RFC 7801 section 5.4: round constants C_1..C_8 and the ten round keys.
func TestRFC7801KeySchedule(t *testing.T) {
	once.Do(initTables)
	for i, s := range []string{
		"6ea276726c487ab85d27bd10dd849401", "dc87ece4d890f4b3ba4eb92079cbeb02",
		"b2259a96b4d88e0be7690430a44f7f03", "7bcd1b0b73e32ba5b79cb140f2551504",
		"156f6d791fab511deabb0c502fd18105", "a74af7efab73df160dd208608b9efe06",
		"c9e8819dc73ba5ae50f5b570561a6a07", "f6593616e6055689adfba18027aa2a08",
	} {
		var a [16]byte
		copy(a[:], blocktest.Unhex(t, s))
		if words(&a) != rc[i] {
			t.Errorf("C_%d mismatch", i+1)
		}
	}
	b, err := NewCipher(blocktest.Unhex(t, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	c := b.(*block)
	for i, s := range []string{
		"8899aabbccddeeff0011223344556677", "fedcba98765432100123456789abcdef",
		"db31485315694343228d6aef8cc78c44", "3d4553d8e9cfec6815ebadc40a9ffd04",
		"57646468c44a5e28d3e59246f429f1ac", "bd079435165c6432b532e82834da581b",
		"51e640757e8745de705727265a0098b1", "5a7925017b9fdd3ed72a91a22286f984",
		"bb44e25378c73123a5f32f73cdb6e517", "72e9dd7416bcf45b755dbaa88e4a4043",
	} {
		var a [16]byte
		copy(a[:], blocktest.Unhex(t, s))
		if words(&a) != c.ek[i] {
			t.Errorf("K_%d = %x, want %s", i+1, c.ek[i], s)
		}
	}
}

func TestKeySize(t *testing.T) {
	blocktest.KeySizes[KeySizeError](t, NewCipher, 64, 32)
}

func TestPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 32))
	blocktest.Panics(t, c)
}

func TestInPlace(t *testing.T) {
	c, _ := NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	blocktest.InPlace(t, c)
}

func FuzzRoundTrip(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 16))
	f.Add(make([]byte, 24), []byte("0123456789abcdef"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xa5}, 16))
	f.Fuzz(func(t *testing.T, key, block []byte) {
		if len(block) < 16 {
			return
		}
		c, err := NewCipher(key)
		if len(key) != 32 {
			if err == nil {
				t.Fatal("bad key accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		blocktest.RoundTrip(t, c, block)
	})
}

func benchBlock(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlock(b, c, 4096, dec)
}

func BenchmarkEncrypt(b *testing.B) { benchBlock(b, false) }
func BenchmarkDecrypt(b *testing.B) { benchBlock(b, true) }
