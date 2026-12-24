# MGM Mode Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-mgm-mode/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/shared_icn.py` and read it. It prints every record that your program receives.
2. Run it. Every byte of its answer is 0, so it wins no games yet.

   ```sh
   python3 run_game.py starters/shared_icn.py
   ```

3. Change the program until it wins. Then run the same program against the fixed sender:

   ```sh
   python3 run_game.py starters/shared_icn.py --exercise fresh-icn
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | Name on the page | The sender | Your program must return |
| --- | --- | --- | --- |
| `shared-icn` | Read the secret record | gives the secret record the ICN of one record that you know | the secret plaintext as bytes |
| `fresh-icn` | Test the fixed sender | gives every record its own new ICN (the fixed sender) | the same |

Every game makes a new 256-bit key and seals eight records with MGM over Magma. Your program calls
`oracle.info()` with nothing between the parentheses, at most 8 times per game. It returns a dictionary:

- `"target"`: the position (0 to 7) of the secret record in the list;
- `"records"`: eight dictionaries with `"icn"`, `"associated_data"`, `"ciphertext"` and `"tag"` (bytes) and
  `"plaintext"` (bytes for the seven records that you know, `None` for the secret record).

You win a game when your answer has exactly the length of the secret plaintext and every byte is right.
The answer is compared with what the receiver opens after it has checked the tag. Text, a list or any other
type ends the run with an error, and so does an answer of more than 16,384 bytes. An error is never counted as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the sender, the receiver and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: a small Magma and MGM for this classroom game, and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself, with the published RFC 9058 and RFC 8891 examples.
  Run them with `python3 -m unittest discover -s tests`.

`labkit/mgm.py` is slow and not constant-time. It exists only so that this kit can seal records the way the
page does. It must never protect real data.
