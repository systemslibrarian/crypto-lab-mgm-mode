# MGM Mode

**Multilinear Galois Mode (RFC 9058) over Magma and Kuznyechik, in the browser, with every intermediate value shown and checked.**

## What It Is

MGM is an authenticated-encryption (AEAD) block cipher mode from the Russian GOST standards, published in English as
[RFC 9058](https://www.rfc-editor.org/rfc/rfc9058). It encrypts in counter mode and authenticates with a multilinear
function: every authenticated block is multiplied, in GF(2^n), by its own coefficient `H_i = E_K(Z_i)` produced by
the block cipher from a second counter, the products are xored, and the sum is encrypted once more to give the tag.
GCM, by contrast, weights every block by a power of one hash subkey `H`. That difference is the subject of this lab.

The lab implements, in plain TypeScript with no runtime dependencies:

- **Magma**, the 64-bit GOST R 34.12-2015 block cipher ([RFC 8891](https://www.rfc-editor.org/rfc/rfc8891));
- **Kuznyechik**, the 128-bit GOST R 34.12-2015 block cipher ([RFC 7801](https://www.rfc-editor.org/rfc/rfc7801));
- **MGM** encryption, tag generation and verify-then-decrypt over both (RFC 9058 sections 4.1 and 4.2).

RFC 9058 is an **Independent Submission**, Informational: it documents a national standard and is not an IETF
recommendation. Its real-world use is the GOST cipher suites for TLS 1.3, [RFC 9367](https://www.rfc-editor.org/rfc/rfc9367),
itself also an Independent Submission.

The page ends with a **Challenge**: you write a short Python program that reads a secret MGM record without the
key, because its sender used one ICN twice, and the page measures how often it works.

**This is a teaching demo, not production crypto.** The implementations are written to be read, not to resist side
channels: nothing here is constant-time, keys live in page memory, and the code has not been reviewed.

## Exhibits

1. **Seal and open.** Seal a message under Magma or Kuznyechik (defaults: RFC 9058's own example key and nonce),
   then act as the receiver: flip one bit of the ciphertext, the associated data or the tag and verify. MGM checks
   the tag before decrypting, so a rejected message releases no plaintext at all. Inputs RFC 9058 forbids — empty
   associated data with empty plaintext, an ICN with its top bit set — are refused, with the reason.
2. **One H, or one H per block.** The headline. For the message you sealed, every authenticated position with the
   coefficient that multiplies it: a GCM-shaped column of powers of one `H`, beside MGM's distinct `H_i`. Step
   through the tag one block at a time: `Z_i`, `H_i = E_K(Z_i)`, `H_i ⊗ block`, the running sum, the length block and
   the final encryption. (The GCM column uses MGM's cipher and field to show the structure; it is not AES-GCM.)
3. **Check every value against RFC 9058.** Runs each of the RFC's four Appendix A examples and sets every computed
   value — each `Y_i`, `E_K(Y_i)`, `Z_i`, `H_i`, running sum, the length block, the final sum and its encrypted tag — beside
   the value the RFC prints.
4. **Repeat the nonce.** Two messages under one ICN: both verify, and `C1 ⊕ C2 = P1 ⊕ P2`, so the equality holds over the common prefix of the two messages. The verdict reads **VERIFIED — AND LEAKED**; a checkbox gives the second
   message its own ICN as the control.
5. **64 bits versus 128.** RFC 9058's confidentiality bound `3(s + 4q)² / 2^n` for a chosen data volume, for both
   block sizes, and the total block budget at the selected message count for a 2^-32 target. Then RFC 9367's TLSTREE re-keying, with records
   per key derived from each suite's `C_3` constant: 8,192 for Kuznyechik-L, 128 for Magma-L, 8 and 1 for the S suites.
6. **Magma's S-box.** GOST 28147-89 defined no S-boxes (RFC 5830: "the standard doesn't define any S-boxes"); Magma
   fixes `id-tc26-gost-28147-param-Z`. Swap two entries and watch the same key and block give a different cipher.
7. **Challenge.** Write the attack of Exhibit 4 yourself in Python, in the page: find the record that reuses the secret
   record's ICN and read the secret. A second exercise runs the same program against a sender that never repeats an ICN.

## Challenge: read a record whose sender reused an ICN

Every game makes a new 256-bit key and seals eight records with the lab's own MGM over Magma (full 8-byte tags). Each
record has its own associated data, `record header: seq=N type=application`. The secret record is
`Transfer <amount> to account <8 digits>, ref <6 characters>` (44 to 46 bytes, about 73 bits of fresh randomness);
the seven others are receipts of 64 to 66 bytes whose plaintext you know.

- **What the program receives.** `recover(oracle)` calls `oracle.info()` (free, at most 8 times, no argument). It
  returns `{"target": i, "records": [...]}`: for each record its `icn`, `associated_data`, `ciphertext` and `tag` as
  bytes, and `plaintext` as bytes, or `None` for the secret record.
- **What it returns.** The secret plaintext as `bytes`.
- **How a game is won.** The answer has exactly the secret's length and every byte is right. It is compared with what
  the lab's receiver `mgmDecrypt` opens after it verifies the tag. Text, lists and other types stop the run as an
  error, never a win.
- **Exercise 1, `shared-icn`** ("Read the secret record" on the page). The broken sender gives the secret record the
  ICN of one known record; two other known records share a different ICN with each other. MGM's encryption counter
  starts at `E_K(0 || ICN)`, so the keystream depends on the key and the ICN only (RFC 9058 section 4.1), and
  `P_secret = C_secret xor C_known xor P_known` over the secret's length.
- **Exercise 2, `fresh-icn`** ("Test the fixed sender" on the page). Every record has its own ICN, as RFC 9058
  section 4.1 requires.
- **Predicted results.** The worked solution wins 10 of 10 games in the first exercise and 0 of 10 in the second. The
  starter (every byte of its answer is 0) and the control (the solution using a known record under another ICN)
  win none. A program that XORs with one known record without looking at its ICN wins about 1 game in 7. One that tries
  all seven and keeps the readable result wins every game in the first exercise and none in the second: it uses the
  same repeated keystream. Guessing the secret succeeds with probability about 2^-73 per game.
- **The Python kit** (`python/`, also offered as `mgm-mode-python-kit.zip` on the page) plays the same games with the
  standard library and `labkit/mgm.py`, a small Magma and MGM for this classroom game only, checked against
  RFC 8891 A.4 and RFC 9058 A.2. Start with `python3 run_game.py starters/shared_icn.py`; add
  `--exercise fresh-icn` for the second exercise. `fixtures/reused-icn.json` holds the published vectors and two fixed
  games made with a third tool (the Magma of the gostcrypto package and a separate MGM script).

## When to Use It

- Use it to see how an AEAD's tag is actually assembled, because MGM shows every intermediate and RFC 9058 prints them.
- Use it to compare MGM's per-block coefficients with GCM's single `H`, because the difference is the mode's design argument.
- Use it to see why 64-bit block ciphers need short key lifetimes, because the bound and RFC 9367's re-keying are computed, not asserted.
- Do not use it to protect real data, because it is a demo app and does not provide hardened operational controls.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-mgm-mode/

Seal and tamper with messages, step through the tag computation, check the implementation against RFC 9058, reuse a
nonce, and move the data-volume slider for both block sizes.

## What Can Go Wrong

- **Repeating an ICN under one key.** The encryption counter depends only on the key and the ICN, so the keystream
  repeats and `C1 ⊕ C2 = P1 ⊕ P2`. MGM still verifies both messages; nothing it checks is wrong. (Exhibit 4.)
- **Encrypting too much under one key with a 64-bit block.** At 32 GiB under one Magma key the confidentiality bound
  exceeds 1 and guarantees nothing; the same volume under Kuznyechik leaves it near 2^-64. (Exhibit 5.)
- **Empty A and empty P together.** RFC 9058 section 6 forbids it: the tag would no longer depend on the nonce. The lab
  refuses it rather than computing it.
- **Not a forgery demo.** GCM's nonce reuse leaks `H`; MGM encrypts its sum before output, and this lab demonstrates
  no forgery against it.

## Real-World Usage

MGM is standardised in Russia (R 1323565.1.026-2019) and used as the AEAD mode for GOST block ciphers in TLS 1.3
(RFC 9367, cipher suites `TLS_GOSTR341112_256_WITH_{KUZNYECHIK,MAGMA}_MGM_{L,S}`) and IPsec. RFC 9367's suites
re-key inside a connection through TLSTREE, more aggressively for Magma than for Kuznyechik.

## How to Run Locally

```
npm ci
npm run dev        # http://localhost:5173/crypto-lab-mgm-mode/
npm test           # Python kit tests, then unit and known-answer tests
npm run test:challenge-mutations  # 58 deliberate mistakes in the Challenge's rules, each caught
npm run test:a11y  # WCAG gate (builds, then serves on port 4659)
npm run test:e2e   # claims suite and the Challenge spec
```

## Build & Verify

- **81 unit tests** (Vitest), 73 for the lab and 8 for the Challenge game. The lab's tests cover every example RFC 8891
  and RFC 7801 print, including all 31 Magma rounds, the
  Kuznyechik round keys and both `pi` tables. They cover **every intermediate value of all four RFC 9058 Appendix A
  examples** (`src/mgm/vectors.ts`, extracted from the RFC text by `scripts/extract-vectors.mjs`, with the text's
  sha256 recorded). They also cover tamper rejection at every byte, refusal of every forbidden input, the
  RFC 7836 / RFC 8891 S-box cross-check, and the bound and TLSTREE arithmetic. The Challenge's tests cover the fixture,
  what `info()` discloses, fresh games, each win condition on its own, every explanation, wrong types and limits.
- **17 Python kit tests** (`unittest`, run first by `npm test`): the published vectors, the fixture games, the solution,
  the control and the fixed sender, each win condition, wrong types and limits, the page's own sentences, and `run_game.py` as a command.
- **52 claims tests** (Playwright, desktop and phone). They re-derive what the page shows by a different route: the
  RFC column against the RFC text, the GCM column and every walk step with an independently written GF(2^n)
  multiplier, the bounds from the formula, and records per key from the printed `C_3`. They also cover the negative
  claim's fixture and visibility, retirement and no-op guards, and the `[hidden]` probe.
- **13 Challenge tests** (Playwright, desktop Chromium, part of `npm run test:e2e`): the panel's place and links, the
  solution, the starter and the control in real Python, the fixed sender, misuse and errors, shared links, and axe
  and reflow at three widths.
- **WCAG 2.1 A/AA gate**, 4 drives (desktop and 380px, dark- and light-preference OS) scanning 26 driven states each with
  axe (violations and incomplete), arithmetic contrast, non-text contrast, reflow, scroller reachability and focus visibility.
- **Mutation set**: `node scripts/mutations.mjs` replays 10 source mutations and counts a kill only when the owning
  test passed unmutated, the patch applied, the build succeeded with a changed bundle, and the test then failed.
  10 of 10 are killed. For the Challenge, `npm run test:challenge-mutations` applies 58 deliberate mistakes to the game's
  rules one at a time and requires the named unit test to fail each time (`mutation-evidence-challenge.json`).

The deploy workflow runs the kit and unit tests, the build, the WCAG gate and the claims suite (with the Challenge
spec), and publishes only if all pass.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **MGM specification.** S. Smyshlyaev (ed.), V. Nozdrunov, V. Shishkin, E. Griboedova. Multilinear Galois Mode (MGM). RFC 9058, 2021. [doi:10.17487/RFC9058](https://doi.org/10.17487/RFC9058). The defining mode-of-operation specification for the intermediate-value walkthrough.
- **Security analysis of MGM.** L. Akhmetzyanova, E. Alekseev, G. Karpunin, V. Nozdrunov. Security of Multilinear Galois Mode (MGM). IACR Cryptology ePrint Archive, Report 2019/123, 2019. [IACR ePrint 2019/123](https://eprint.iacr.org/2019/123). The security analysis of MGM itself, cited by RFC 9058 as [SEC-MGM] for the mode's security bounds: the source of the confidentiality bound 3(s + 4q)^2 / 2^n that Exhibit 5 evaluates for a 64-bit and a 128-bit block.
- **Original GCM analysis.** D. A. McGrew, J. Viega. The Security and Performance of the Galois/Counter Mode (GCM) of Operation. Progress in Cryptology – INDOCRYPT 2004, Springer, 2004. [doi:10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27). Analyses GCM, which authenticates with universal hashing built on multiplication in a binary finite field, and shows it secure in the standard model of concrete security: the GCM side of Exhibit 2, where every block is weighted by a power of one hash subkey H instead of MGM's distinct H_i.
- **Nonce reuse in deployed AES-GCM.** H. Böck, A. Zauner, S. Devlin, J. Somorovsky, P. Jovanovic. Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS. USENIX Workshop on Offensive Technologies (WOOT), 2016. [IACR ePrint 2016/475](https://eprint.iacr.org/2016/475). An Internet-wide scan finds 184 HTTPS servers that repeat AES-GCM nonces, which fully breaks the authenticity of their connections: real senders making the mistake of Exhibit 4 and the Challenge; for GCM the result is a forgery, where this lab's nonce-reuse exhibit shows MGM's keystream leak and no forgery.
- **Birthday-bound attacks on 64-bit block ciphers (Sweet32).** K. Bhargavan, G. Leurent. On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN. ACM Conference on Computer and Communications Security (CCS), 2016. [doi:10.1145/2976749.2978423](https://doi.org/10.1145/2976749.2978423). Turns the birthday bound of a 64-bit block, about 2^32 blocks, into practical attacks on 3DES in HTTPS and Blowfish in OpenVPN after about 785 GB of captured traffic: why Exhibit 5 gives a 64-bit block such as Magma's a far shorter key life than Kuznyechik's 128-bit block.
- **Magma block cipher.** V. Dolmatov (ed.), D. Baryshkov. GOST R 34.12-2015: Block Cipher "Magma". RFC 8891, 2020. [doi:10.17487/RFC8891](https://doi.org/10.17487/RFC8891). The 64-bit block cipher used by the MGM profile.
- **Kuznyechik block cipher.** V. Dolmatov (ed.). GOST R 34.12-2015: Block Cipher "Kuznyechik". RFC 7801, 2016. [doi:10.17487/RFC7801](https://doi.org/10.17487/RFC7801). The 128-bit block cipher used by the MGM profile.
- **Hidden structure of Kuznyechik's S-box.** A. Biryukov, L. Perrin, A. Udovenko. Reverse-Engineering the S-Box of Streebog, Kuznyechik and STRIBOBr1. Advances in Cryptology – EUROCRYPT 2016, Springer, 2016. [doi:10.1007/978-3-662-49890-3_15](https://doi.org/10.1007/978-3-662-49890-3_15). Recovers a hidden structure in the 8-bit S-box that Kuznyechik shares with Streebog, whose design rationale was never published, and finds that one of its small 4-bit S-boxes has a probability-1 differential: the pi table that the lab's Kuznyechik implements and tests.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [World Ciphers](https://systemslibrarian.github.io/crypto-lab-world-ciphers/)
- [Feistel Forge](https://systemslibrarian.github.io/crypto-lab-feistel-forge/)
- [Sleeve Check](https://systemslibrarian.github.io/crypto-lab-sleeve-check/)
- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
