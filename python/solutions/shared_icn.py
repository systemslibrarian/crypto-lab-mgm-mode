def recover(oracle) -> bytes:
    info = oracle.info()
    records = info["records"]
    secret = records[info["target"]]
    c = secret["ciphertext"]
    n = len(c)

    # MGM's keystream E_K(Y_i) starts from Y_1 = E_K(0 || ICN). It depends on the key and the ICN
    # only, not on the associated data. So look for a known record sealed under the secret's ICN.
    for record in records:
        known = record["plaintext"]
        if known is None:
            continue  # this is the secret record itself
        if record["icn"] == secret["icn"] and len(known) >= n:
            # Same keystream KS: C_secret = P_secret xor KS and C_known = P_known xor KS.
            # XOR the two ciphertexts: KS cancels. XOR the known plaintext: P_secret is left.
            # Only the first n bytes are needed, because the secret record is shorter.
            return xor(c, record["ciphertext"][:n], known[:n])

    # No known record shares the ICN, so no keystream cancels. Return a guess: every byte is 0.
    return bytes(n)
