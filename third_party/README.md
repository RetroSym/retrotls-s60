# Third-party code

## bearssl/ — BearSSL 0.6

- Source: https://www.bearssl.org/git/BearSSL (git clone), tag `v0.6`
- Commit: `8ef7680081c61b486622f2d983c0d3d21e83caad`
- sha256 of `git archive --format=tar v0.6`: `01f0c2eaf4212bf58b990bedc4fc874190ea40a8d05608fedc60c565b953945f`
- sha256 of LICENSE.txt: `771bf18c8633ea69ec9b07d2e604c4b99b7bef41b0f5ce6385d24df4448f61ca`
- License: MIT (bearssl/LICENSE.txt, kept unmodified)
- Local changes: none. Configuration is passed as -D flags by ../build.sh
  (no OS entropy/time, 32-bit, no unaligned access, no asm/intrinsics);
  libc headers come from ../libc/.
- Untrusted downloaded code: nothing inside it (scripts, T0Comp.exe,
  Makefile) is run; only its src/*.c and inc/*.h are compiled by ../build.sh.
