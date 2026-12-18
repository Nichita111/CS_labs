# Lab 6 · Hash Functions and Digital Signatures

The message of Lab 2 signed with RSA (n of 3072 bits, hash Whirlpool, task 2) and ElGamal (the lab's 2048-bit p, g = 2, hash RIPEMD-320, task 3); k = 19, so both hashes are number 20 of their lists. Whirlpool and RIPEMD-320 are implemented in `hashes.py` and checked against OpenSSL and the published test vectors. Python 3, standard library only. The report is in [REPORT.md](REPORT.md).

```
python3 main.py                          # interactive program (needs ../lab2/data/V19.txt for the Lab 2 message)
python3 -m unittest discover tests -v    # unit tests
./scripts/take_screenshots.sh            # regenerates images/ (macOS, Terminal.app)
```
