def recover(oracle) -> bytes:
    info = oracle.info()
    records = info["records"]          # eight sealed records, in the order they were sent
    secret = records[info["target"]]   # the record whose plaintext you must return

    # What an eavesdropper sees for each record, and what you already know.
    for number, record in enumerate(records, start=1):
        known = record["plaintext"]    # bytes, or None for the secret record
        print(number, "ICN", record["icn"].hex(), "|", len(record["ciphertext"]), "bytes |",
              "secret" if known is None else known.decode())

    # TODO: return the secret record's plaintext as bytes, with exactly as many bytes as its ciphertext.
    # For now every byte of the answer is 0, so the program wins no game.
    return bytes(len(secret["ciphertext"]))
