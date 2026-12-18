// Driver for a Go implementation of SHRINCS verification with the interface of
// the package github.com/phoebeorf/shrincs-go:
//
//	func Verify(message, signature, ctx, pubkey []byte) bool
//
// Reads the lines written by ximpl/flatten_verify.py from stdin
// ("id<TAB>pubkey<TAB>msg<TAB>ctx<TAB>sig<TAB>expected", hex fields, possibly empty)
// and prints one line per case: "OK|MISMATCH<TAB>id<TAB>expected<TAB>got", or
// "MALFORMED<TAB>id". The exit status is 0 only if at least one case was verified
// and every case matches.
//
// A valid case that verifies must also pass the derived checks of
// ximpl/cxx/verify_tsv.cpp that this interface allows: its size range, and the
// rejection of changed signatures, keys, messages and contexts, and of a shortened
// key. SignatureSize(indicator) is left out: the package has no such function.
// A failure is reported as "MISMATCH<TAB>id<TAB>1<TAB>1<TAB>check".
// ci/check.sh builds this file as a command inside a copy of the module.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	shrincs "github.com/phoebeorf/shrincs-go"
)

// The largest context; the package checks it but does not export it.
const contextSizeMax = 255

func fromHex(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// derivedChecks returns the name of the first derived check that fails, or "".
func derivedChecks(msg, sig, ctx, pk []byte) string {
	verify := shrincs.Verify
	if !(len(sig) == shrincs.SLSignatureSize ||
		(len(sig) >= shrincs.SFSignatureSizeMin && len(sig) <= shrincs.SFSignatureSizeMax)) {
		return "signature size out of range"
	}
	step := 7
	if len(sig) == shrincs.SLSignatureSize {
		step = 97
	}
	for pos := 0; pos < len(sig); {
		bad := append([]byte(nil), sig...)
		bad[pos] ^= 1 << (pos % 8)
		if verify(msg, bad, ctx, pk) {
			return fmt.Sprintf("signature byte %d flipped", pos)
		}
		if pos < 32 {
			pos++
		} else {
			pos += step
		}
	}
	for pos := range pk {
		bad := append([]byte(nil), pk...)
		bad[pos] ^= 0x80
		if verify(msg, sig, ctx, bad) {
			return fmt.Sprintf("pubkey byte %d flipped", pos)
		}
	}
	for _, cut := range []int{1, 16, len(sig) - 1, len(sig)} {
		if verify(msg, sig[:len(sig)-cut], ctx, pk) {
			return fmt.Sprintf("signature shortened by %d", cut)
		}
	}
	for _, extra := range []int{1, 16} {
		longer := append(append([]byte(nil), sig...), make([]byte, extra)...)
		if verify(msg, longer, ctx, pk) {
			return fmt.Sprintf("signature extended by %d", extra)
		}
	}
	if verify(append(append([]byte(nil), msg...), 0), sig, ctx, pk) {
		return "message extended"
	}
	otherCtx := append([]byte(nil), ctx...)
	if len(otherCtx) < contextSizeMax {
		otherCtx = append(otherCtx, 0)
	} else {
		otherCtx[len(otherCtx)-1] ^= 1
	}
	if verify(msg, sig, otherCtx, pk) {
		return "context changed"
	}
	if len(pk) == shrincs.PubKeySize && verify(msg, sig, ctx, pk[:shrincs.PubKeySize-1]) {
		return "pubkey shortened"
	}
	return ""
}

func main() {
	var total, mismatches, malformed, derived int
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<16), 1<<24)
	out := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		line := in.Text()
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		var pk, msg, ctx, sig []byte
		ok := len(f) == 6 && (f[5] == "0" || f[5] == "1")
		for i, dst := range []*[]byte{&pk, &msg, &ctx, &sig} {
			if ok {
				*dst, ok = fromHex(f[i+1])
			}
		}
		if !ok {
			malformed++
			fmt.Fprintf(out, "MALFORMED\t%s\n", f[0])
			continue
		}
		expected := f[5] == "1"
		got := shrincs.Verify(msg, sig, ctx, pk)
		total++
		if got != expected {
			mismatches++
			fmt.Fprintf(out, "MISMATCH\t%s\t%d\t%d\n", f[0], b2i(expected), b2i(got))
			continue
		}
		if expected {
			derived++
			if failed := derivedChecks(msg, sig, ctx, pk); failed != "" {
				mismatches++
				fmt.Fprintf(out, "MISMATCH\t%s\t1\t1\t%s\n", f[0], failed)
				continue
			}
		}
		fmt.Fprintf(out, "OK\t%s\t%d\t%d\n", f[0], b2i(expected), b2i(got))
	}
	if err := in.Err(); err != nil {
		out.Flush()
		fmt.Fprintln(os.Stderr, "error: the input could not be read to the end:", err)
		os.Exit(1)
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "error: flush:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%d cases (%d valid with derived checks), %d mismatches, %d malformed\n",
		total, derived, mismatches, malformed)
	if mismatches == 0 && malformed == 0 && total > 0 {
		os.Exit(0)
	}
	os.Exit(1)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
